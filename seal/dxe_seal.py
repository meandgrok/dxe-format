# dxe_seal.py - DXE Seal v1 (dxe: 4): append-only entries with author + generator signatures, a signing policy
# that lives in the chain (genesis entry, changed only by entries that meet the policy in force), and bodies
# sealed to recipient keys with the entry header left readable. Stdlib only. DEMO keys only.
# Entry layout dxs 2 (magic dxe-seal/2) adds media: any file type (media_type, body_encoding, body_size,
# content_sha256) and detached blobs for big files. dxs 1 entries keep their exact old bytes and still verify.
# Spec: SEAL-v1.md beside this file. Does not touch the v3 files (dxe_common/dxe_verify are vendored by File Cabinet).
import os, sys, re, glob, time, base64, hashlib, argparse
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from dxe_common import sha256, b32, short_id, word_name, key_fp, ed_pub, ed_sign, ed_verify, ENGINE  # noqa
import crypt_pure as C

DXS = '2'                              # the layout new entries are written in
MAGIC = 'dxe-seal/1'                   # crypto labels (wrap / body aad) stay on /1 for every layout
LETTER = 'aleph'                       # forks are not part of Seal v1 (open question), so every entry is on aleph
SIGNED_V1 = ['dxs', 'seq', 'addr', 'prev', 'kind', 'tps', 'note', 'policy', 'recipients', 'body_enc', 'body_sha256']
MEDIA_FIELDS = ['media_type', 'body_encoding', 'body_size', 'content_sha256', 'blob']
SIGNED = SIGNED_V1 + MEDIA_FIELDS      # every header field any layout knows, in canonical order
LAYOUTS = {'1': ('dxe-seal/1', SIGNED_V1), '2': ('dxe-seal/2', SIGNED)}   # dxs -> (magic, signed fields in order)
REQUIRED = ['dxs', 'seq', 'prev', 'kind', 'tps', 'body_enc', 'body_sha256']
REQUIRED_V2 = ['body_encoding', 'body_size', 'content_sha256']
KINDS = ('genesis', 'text', 'policy', 'media')
ENCODINGS = ('raw', 'base64', 'detached')
# media types a reader here can hand to a viewer (text is printed; the rest are extracted with the right extension)
EXT_TYPES = {'.txt': 'text/plain', '.md': 'text/markdown', '.sky': 'text/plain', '.html': 'text/html', '.css': 'text/css',
             '.csv': 'text/csv', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif',
             '.webp': 'image/webp', '.svg': 'image/svg+xml', '.mp4': 'video/mp4', '.webm': 'video/webm',
             '.mp3': 'audio/mpeg', '.wav': 'audio/wav', '.ogg': 'audio/ogg', '.pdf': 'application/pdf'}
SHOWABLE = set(EXT_TYPES.values())
TYPE_EXT = {}
for _e, _t in EXT_TYPES.items(): TYPE_EXT.setdefault(_t, _e)
OCTET = 'application/octet-stream'
BLOB_DIR = 'blobs'
ROLES = ('author', 'generator')
ENC_PLAIN, ENC_SEALED = 'plain', 'x25519-chacha20poly1305'

class NotAllowed(Exception): pass
class Closed(NotAllowed): pass
class Malformed(ValueError): pass
class ContentMismatch(ValueError): pass       # decoded content does not match the signed size / content_sha256

def _b32d(s): return base64.b32decode(s.upper() + '=' * (-len(s) % 8))
def addr_of(seq): return f'{LETTER}0.{seq:02d}'

# ---------- keys (DEMO) ----------
def load_key(path):
    """DEMO key file (maker: / seed_hex:). Returns {name, seed, pub, fp}. Never prints the seed."""
    with open(path, encoding='utf-8') as f:
        kv = dict(l.split(': ', 1) for l in f.read().splitlines() if ': ' in l and not l.startswith('#'))
    seed = bytes.fromhex(kv['seed_hex'].strip()); pub = ed_pub(seed)
    return {'name': kv['maker'].strip(), 'seed': seed, 'pub': pub, 'fp': key_fp(pub)}

def x_fp(pub): return 'x25519:' + b32(pub)
def recipient(name, secret32):
    """An X25519 recipient from a 32-byte secret. Returns {name, secret, pub, fp}."""
    pub = C.x25519_pub(secret32); return {'name': name, 'secret': secret32, 'pub': pub, 'fp': x_fp(pub)}

# ---------- policy ----------
# canonical text: authors=<set>;need_author=<n>;generators=<set>;need_generator=<n>
# <set> = any | none | fp,fp,... (ed25519 fingerprints, sorted, no duplicates)
def make_policy(authors='any', need_author=1, generators='any', need_generator=1):
    def s(v):
        if v in ('any', 'none'): return v
        v = sorted(set(v)); return ','.join(v) if v else 'none'
    return f'authors={s(authors)};need_author={int(need_author)};generators={s(generators)};need_generator={int(need_generator)}'

CLOSED_POLICY = make_policy('none', 1, 'none', 1)

def parse_policy(text):
    parts = text.split(';')
    if [p.split('=', 1)[0] for p in parts] != ['authors', 'need_author', 'generators', 'need_generator']:
        raise Malformed('policy fields must be authors;need_author;generators;need_generator in that order')
    kv = dict(p.split('=', 1) for p in parts)
    pol = {}
    for role, sk, nk in (('author', 'authors', 'need_author'), ('generator', 'generators', 'need_generator')):
        sv, nv = kv[sk], kv[nk]
        if not re.fullmatch(r'0|[1-9]\d?', nv): raise Malformed(f'{nk} must be 0-99')
        if sv in ('any', 'none'): keys = sv
        else:
            keys = sv.split(',')
            if any(not re.fullmatch(r'ed25519:[a-z2-7]{52}', k) for k in keys): raise Malformed(f'{sk} has a bad fingerprint')
        pol[role] = (keys, int(nv))
    if pol['author'][1] == 0 and pol['generator'][1] == 0: raise Malformed('a policy must need at least one signature')
    canon = make_policy(pol['author'][0], pol['author'][1], pol['generator'][0], pol['generator'][1])
    if canon != text: raise Malformed('policy is not in canonical form (sets sorted, no duplicates)')
    return pol

def satisfiable(pol):
    return all(n == 0 or keys == 'any' or (keys != 'none' and len(keys) >= n) for keys, n in pol.values())

def policy_state(pol): return 'open' if satisfiable(pol) else 'closed'

def meets(pol, valid_sigs):
    """valid_sigs: [(role, fp)] that verified. Returns (ok, why)."""
    for role, (keys, n) in pol.items():
        got = {fp for r, fp in valid_sigs if r == role and (keys == 'any' or (keys != 'none' and fp in keys))}
        if len(got) < n: return False, f'needs {n} {role} signature(s) from {"any key" if keys == "any" else "its " + role + " set"}, has {len(got)}'
    return True, ''

# ---------- canonical bytes ----------
def _check_value(k, v):
    if '\n' in v or '\r' in v: raise Malformed(f'{k} may not contain a line break')
    if v != v.strip(' \t'): raise Malformed(f'{k} may not start or end with spaces')

def layout(rec):
    """(magic, signed fields) for this entry's dxs. dxs 1 = the original 11 fields, dxs 2 = those plus the 5 media fields."""
    d = rec.get('dxs', '')
    if d not in LAYOUTS: raise Malformed(f'unknown dxs {d}')
    return LAYOUTS[d]

def canonical(rec):
    """The exact signed bytes: magic LF, then name=value LF for every signed field of the entry's layout, in order
    (absent = empty). dxs 1 -> dxe-seal/1 + 11 lines (unchanged); dxs 2 -> dxe-seal/2 + 16 lines."""
    magic, fields = layout(rec)
    extra = [k for k in rec if k not in fields]
    if extra: raise Malformed(f'field {extra[0]} is not signed in dxs {rec["dxs"]}')
    for k in fields: _check_value(k, rec.get(k, ''))
    return (magic + '\n' + ''.join(f'{k}={rec.get(k, "")}\n' for k in fields)).encode('utf-8')

def entry_hash(rec): return hashlib.sha256(canonical(rec)).hexdigest()

def sig_message(role, rec):
    if role not in ROLES: raise ValueError('role must be author or generator')
    return (layout(rec)[0] + ' sig\nrole=' + role + '\n').encode('utf-8') + canonical(rec)

# ---------- media ----------
def guess_type(path):
    return EXT_TYPES.get(os.path.splitext(path)[1].lower(), OCTET)

def _check_type(t):
    if t and not re.fullmatch(r'[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*', t):
        raise Malformed(f'media_type {t!r} is not a lowercase type/subtype name')

def can_show(media_type): return media_type == '' or media_type.startswith('text/') or media_type in SHOWABLE

def b64_body(data):
    s = base64.b64encode(data).decode('ascii')
    return '\n'.join(s[i:i + 76] for i in range(0, len(s), 76))

def b64_unbody(body):
    """Strict: base64 in 76-char lines, exactly as b64_body writes it (one stored form per content)."""
    try: data = base64.b64decode(body.replace('\n', ''), validate=True)
    except Exception: raise Malformed('base64 body does not decode')
    if b64_body(data) != body: raise Malformed('base64 body is not in canonical form (76-char lines, LF)')
    return data

def _check_blob_name(name):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', name) or '..' in name:
        raise Malformed(f'blob {name!r} must be a plain file name (letters, digits, . _ -; no folders)')

def blob_path(env, name): _check_blob_name(name); return os.path.join(env, BLOB_DIR, name)

def check_content(rec, data):
    """Decoded content bytes vs the signed body_size / content_sha256. Raises ContentMismatch."""
    if str(len(data)) != rec.get('body_size'): raise ContentMismatch(f'content is {len(data)} bytes, body_size says {rec.get("body_size")}')
    if sha256(data) != rec.get('content_sha256'): raise ContentMismatch('content does not match content_sha256')

# ---------- sealing ----------
def _body_aad(rec):
    return (MAGIC + ' body\n' + ''.join(f'{k}={rec.get(k, "")}\n' for k in ('seq', 'addr', 'prev', 'kind', 'tps', 'note', 'recipients'))).encode('utf-8')

def _wrap_parts(shared, eph_pub, rpub, rfp):
    key = C.hkdf(shared, eph_pub + rpub, (MAGIC + ' wrap').encode())
    return key, bytes(12), (MAGIC + ' wrap\n' + rfp + '\n').encode() + eph_pub

def seal_body(plaintext, rec, recipients_pub):
    """plaintext str or bytes -> sealed body text. recipients_pub: [x25519 fp]. rec carries the readable header fields."""
    if isinstance(plaintext, str): plaintext = plaintext.encode('utf-8')
    cek, nonce = os.urandom(32), os.urandom(12)
    lines = ['EOS1 ' + ENC_SEALED]
    for rfp in sorted(recipients_pub):
        rpub = _b32d(rfp[len('x25519:'):]); esec = os.urandom(32); epub = C.x25519_pub(esec)
        k, n, aad = _wrap_parts(C.x25519_shared(esec, rpub), epub, rpub, rfp)
        lines.append(f'to: {rfp} {b32(epub)} {b32(C.aead_seal(k, n, cek, aad))}')
    ct = C.aead_seal(cek, nonce, plaintext, _body_aad(rec))
    lines += [f'nonce: {b32(nonce)}', 'ct: ' + base64.b64encode(ct).decode()]
    return '\n'.join(lines)

def parse_sealed(body):
    ls = body.split('\n')
    if not ls or ls[0] != 'EOS1 ' + ENC_SEALED: raise Malformed('sealed body must start with "EOS1 ' + ENC_SEALED + '"')
    to, nonce, ct = [], None, None
    for l in ls[1:]:
        if l.startswith('to: '):
            p = l[4:].split(' ')
            if len(p) != 3: raise Malformed('bad to: line')
            to.append(p)
        elif l.startswith('nonce: '): nonce = _b32d(l[7:])
        elif l.startswith('ct: '): ct = base64.b64decode(l[4:], validate=True)
        else: raise Malformed('unexpected line in sealed body')
    if nonce is None or ct is None or len(nonce) != 12: raise Malformed('sealed body needs nonce and ct')
    return to, nonce, ct

def open_body(rec, body, rcpt, raw=False):
    """Decrypt a sealed body with a recipient {secret, pub, fp}. Raises NotAllowed if this key can't open it.
    Returns text (str), or the plaintext bytes when raw=True."""
    if rec.get('body_enc') == ENC_PLAIN: return body.encode('utf-8') if raw else body
    if rcpt is None: raise NotAllowed('this body is sealed; a recipient key is needed to open it')
    to, nonce, ct = parse_sealed(body)
    mine = [t for t in to if t[0] == rcpt['fp']]
    if not mine: raise NotAllowed('this envelope entry is not sealed to that recipient key')
    _, epb, wrapped = mine[0]; epub = _b32d(epb)
    k, n, aad = _wrap_parts(C.x25519_shared(rcpt['secret'], epub), epub, rcpt['pub'], rcpt['fp'])
    try:
        cek = C.aead_open(k, n, _b32d(wrapped), aad)
        pt = C.aead_open(cek, nonce, ct, _body_aad(rec))
    except C.AuthFailed as e: raise NotAllowed(f'decrypt failed: {e}')
    return pt if raw else pt.decode('utf-8')

# ---------- entry files ----------
def render_entry(rec, body, sigs):
    head = '\n'.join(f'{k}: {rec[k]}' for k in layout(rec)[1] if rec.get(k, '') != '')
    h = entry_hash(rec)
    tail = [f'entry_hash: {h}', f'dx_name: M2X2.6-{(sigs[0][1] if sigs else "anon")}-{short_id(h)}.{word_name(h)}']
    tail += [f'sig: {role} {name} {fp} {s}' for role, name, fp, s in sigs]
    return head + '\n<---\n' + body + '\n---@\n' + '\n'.join(tail) + '\n'

def parse_entry(raw):
    if raw.startswith('\ufeff'): raise Malformed('entry has a BOM')
    if '\r' in raw: raise Malformed('entry has CR line endings')
    if '\n<---\n' not in raw or '\n---@\n' not in raw: raise Malformed('entry is missing <--- or ---@')
    head, rest = raw.split('\n<---\n', 1)
    body, tail = rest.rsplit('\n---@\n', 1)
    rec = {}
    for l in head.split('\n'):
        if ': ' not in l: raise Malformed(f'bad header line {l[:40]!r}')
        k, v = l.split(': ', 1)
        if k not in SIGNED: raise Malformed(f'unknown header field {k} (every header field is signed; extras are refused)')
        if k in rec: raise Malformed(f'duplicate header field {k}')
        rec[k] = v
    for k in REQUIRED:
        if k not in rec: raise Malformed(f'missing {k}')
    if rec['dxs'] in LAYOUTS:
        stray = [k for k in rec if k not in LAYOUTS[rec['dxs']][1]]
        if stray: raise Malformed(f'unknown header field {stray[0]} (not signed in dxs {rec["dxs"]}; extras are refused)')
    meta, sigs = {}, []
    for l in tail.split('\n'):
        if not l: continue
        k, _, v = l.partition(': ')
        if k == 'sig':
            p = v.split(' ')
            if len(p) != 4: raise Malformed('sig line must be: sig: <role> <name> <ed25519 fp> <signature>')
            sigs.append(tuple(p))
        elif k in ('entry_hash', 'dx_name') and k not in meta: meta[k] = v
        else: raise Malformed(f'unexpected line after ---@: {l[:40]!r}')
    return rec, body, meta, sigs

def _read(path):
    with open(path, 'rb') as f: return f.read().decode('utf-8')

def _write(path, text):
    with open(path, 'w', encoding='utf-8', newline='\n') as f: f.write(text)

def load_entries(env):
    out = []
    for p in sorted(glob.glob(os.path.join(env, 'entry.pip', '*.ent'))): out.append((os.path.basename(p), _read(p)))
    return out

# ---------- verify ----------
def check(env):
    """Replay the chain. Returns {status: intact|tampered, state: open|closed, entries: [...], problems, notes}."""
    out = {'name': os.path.basename(env.rstrip('\\/')), 'engine': ENGINE, 'entries': [], 'problems': [], 'notes': [],
           'state': None, 'policy': None}
    parsed = []
    for fn, raw in load_entries(env):
        try:
            rec, body, meta, sigs = parse_entry(raw)
            if not re.fullmatch(r'0|[1-9]\d*', rec['seq']): raise Malformed('seq must be a plain number')
            parsed.append((int(rec['seq']), fn, rec, body, meta, sigs))
        except (Malformed, ValueError, KeyError) as e:
            out['problems'].append(f'{fn}: malformed ({e})')
    parsed.sort(key=lambda x: x[0])
    if [x[0] for x in parsed] != list(range(len(parsed))): out['problems'].append('entry numbers are not 0, 1, 2 ... with no gaps or repeats')
    pol, prev, ok = None, 'GENESIS', not out['problems']
    for seq, fn, rec, body, meta, sigs in (parsed if ok else []):
        item = {'seq': seq, 'file': fn, 'kind': rec.get('kind'), 'addr': addr_of(seq), 'sigs': [], 'problems': []}
        out['entries'].append(item); p = item['problems']
        try:
            if rec['dxs'] not in LAYOUTS: raise Malformed(f'unknown dxs {rec["dxs"]}')
            if 'addr' in rec and rec['addr'] != addr_of(seq): p.append(f'address {rec["addr"]} does not match entry {seq} (should be {addr_of(seq)})')
            if not re.fullmatch(r'0|[1-9]\d*', rec['tps']): p.append('tps must be a plain number')
            h = entry_hash(rec); item['entry_hash'] = h
            if meta.get('entry_hash') != h: p.append('entry_hash does not match the header (entry changed)')
            if sha256(body.encode('utf-8')) != rec['body_sha256']: p.append('body does not match its fingerprint')
            if rec['prev'] != prev: p.append('prev does not match the entry before it (chain broken)')
            kind = rec['kind']
            if kind not in KINDS or (kind == 'media' and rec['dxs'] == '1'): p.append(f'unknown kind {kind}')
            if (seq == 0) != (kind == 'genesis'): p.append('the first entry, and only the first, must be kind: genesis')
            newpol = None
            if kind in ('genesis', 'policy'):
                if 'policy' not in rec: p.append(f'{kind} entry needs a policy')
                else: newpol = parse_policy(rec['policy'])
            elif 'policy' in rec: p.append('only genesis and policy entries may carry a policy')
            if rec['body_enc'] == ENC_PLAIN:
                if rec.get('recipients'): p.append('plain body with recipients listed')
            elif rec['body_enc'] == ENC_SEALED:
                rs = rec.get('recipients', '').split(',') if rec.get('recipients') else []
                if not rs or rs != sorted(set(rs)) or any(not re.fullmatch(r'x25519:[a-z2-7]{52}', r) for r in rs):
                    p.append('sealed body needs a sorted list of x25519 recipients')
                to, _, _ = parse_sealed(body)
                if sorted(t[0] for t in to) != rs: p.append('sealed body recipients differ from the signed recipients list')
            else: p.append(f'unknown body_enc {rec["body_enc"]}')
            if rec['dxs'] != '1': _check_media(env, rec, body, item, p)
            else: item['content'] = 'checked (dxs 1 text)'
            # signatures: each one verified on its own, over role + canonical bytes
            valid, seen = [], set()
            for role, name, fp, s in sigs:
                st = 'valid'
                if role not in ROLES: st = 'bad role'
                elif not re.fullmatch(r'ed25519:[a-z2-7]{52}', fp): st = 'bad key'
                elif (role, fp) in seen: st = 'duplicate'
                else:
                    try: good = ed_verify(_b32d(fp[8:]), sig_message(role, rec), _b32d(s))
                    except Exception: good = False
                    st = 'valid' if good else 'INVALID'
                seen.add((role, fp)); item['sigs'].append({'role': role, 'name': name, 'fp': fp, 'status': st})
                if st == 'valid': valid.append((role, fp))
                else: p.append(f'{role} signature by {name} is {st}')
            if not sigs: p.append('no signatures')
            gov = newpol if seq == 0 else pol
            if gov is not None and not p:
                if not satisfiable(gov): p.append('envelope is closed: the policy in force can not be met by any entry')
                else:
                    m, why = meets(gov, valid)
                    if not m: p.append('does not meet the signing policy: ' + why)
            for sg in item['sigs']:
                if gov and sg['status'] == 'valid':
                    keys = gov[sg['role']][0]; sg['counted'] = keys == 'any' or (keys != 'none' and sg['fp'] in keys)
        except (Malformed, ValueError, KeyError) as e:
            p.append(f'malformed ({e})')
        if p: ok = False; break
        if item.get('content') == 'blob missing':
            out['notes'].append(f'#{seq}: detached blob {rec["blob"]} is missing - signatures and chain checked, content not checked')
        if not can_show(item.get('media_type', '')):
            out['notes'].append(f"#{seq}: valid, can't show this format ({item['media_type']}) - hashes and signatures checked")
        if newpol is not None: pol = newpol; out['policy'] = rec['policy']
        prev = h
    out['state'] = policy_state(pol) if pol else None
    if ok and out['entries']:
        hd = read_header(env)
        if hd.get('head_hash') != prev or hd.get('policy') != out['policy']: out['notes'].append('header out of date (chain is the truth)')
    out['head_hash'] = prev if ok else None
    out['status'] = 'intact' if ok and out['entries'] else 'tampered'
    out['missing_blobs'] = [e['seq'] for e in out['entries'] if e.get('content') == 'blob missing'] if ok else []
    out['result'] = ('chain intact - every entry linked, signed and within policy.' if out['status'] == 'intact'
                     else 'TAMPERED or REFUSED - chain broken or policy not met.')
    if out['status'] == 'intact' and out['missing_blobs']:
        out['result'] += f' {len(out["missing_blobs"])} detached blob(s) missing, so their content is unchecked.'
    return out

def _check_media(env, rec, body, item, p):
    """dxs 2 media rules. Sets item media_type / content: checked | sealed (recipient checks) | blob missing."""
    for k in REQUIRED_V2:
        if rec.get(k, '') == '': p.append(f'dxs 2 entry needs {k}'); return
    mt, enc = rec.get('media_type', ''), rec['body_encoding']
    _check_type(mt); item['media_type'] = mt
    if enc not in ENCODINGS: p.append(f'unknown body_encoding {enc}'); return
    if not re.fullmatch(r'0|[1-9]\d*', rec['body_size']): p.append('body_size must be a plain number'); return
    if not re.fullmatch(r'[0-9a-f]{64}', rec['content_sha256']): p.append('content_sha256 must be 64 lowercase hex'); return
    if (enc == 'detached') != ('blob' in rec): p.append('body_encoding detached and a blob name go together'); return
    if enc == 'detached':
        if rec['body_enc'] != ENC_PLAIN or body != '': p.append('a detached entry carries no body and is not sealed'); return
        bp = blob_path(env, rec['blob'])
        if not os.path.isfile(bp): item['content'] = 'blob missing'; return
        with open(bp, 'rb') as f: data = f.read()
    elif rec['body_enc'] == ENC_SEALED:
        item['content'] = 'sealed (only a recipient can check content_sha256)'; return
    elif enc == 'raw': data = body.encode('utf-8')
    else: data = b64_unbody(body)
    try: check_content(rec, data); item['content'] = 'checked'
    except ContentMismatch as e: p.append(('detached blob ' + rec['blob'] + ': ' if enc == 'detached' else '') + str(e))

def why(r): return '; '.join([f'#{e["seq"]}: ' + ', '.join(e['problems']) for e in r['entries'] if e['problems']] + r['problems'])

# ---------- header (readable, unsigned: the chain is the truth) ----------
def read_header(env):
    p = os.path.join(env, 'header.meta')
    if not os.path.isfile(p): return {}
    h = {}
    for l in _read(p).split('\n'):
        if ': ' in l and not l.startswith(' '): k, v = l.split(': ', 1); h.setdefault(k, v)
    return h

def _write_header(env, entries, pol_text, keyring):
    g_rec, g_hash = entries[0][0], entries[0][1]; head_rec, head_hash = entries[-1][0], entries[-1][1]
    origin = next(iter(keyring), 'anon')
    top = (f'dx_pip: M2X2.6-{origin}-{short_id(g_hash)}.{word_name(g_hash)}\ndxe: 4\nseal: {head_rec["dxs"]}\n'
           f'version_ctrl: v.{addr_of(len(entries) - 1)}\ntype_class: storage-unit\n<---\n')
    body = [f'genesis_hash: {g_hash}', f'head_hash: {head_hash}', f'entries: {len(entries)}',
            f'policy_state: {policy_state(parse_policy(pol_text))}', f'policy: {pol_text}',
            f'head_body: {head_rec["body_enc"]}'] + ([f'head_recipients: {head_rec["recipients"]}'] if head_rec.get('recipients') else []) + \
           ([f'head_media: {head_rec["media_type"]}'] if head_rec.get('media_type') else []) + \
           ['keyring:'] + [f'  {n}: {fp}' for n, fp in keyring.items()]
    _write(os.path.join(env, 'header.meta'), top + '\n'.join(body) + '\n---@\n')

# ---------- write ----------
def _state(env):
    """(entries [(rec, hash, sigs)], policy text in force, keyring) from a verified envelope."""
    r = check(env)
    if r['status'] != 'intact': raise NotAllowed('refusing to append to an envelope that does not verify: ' + why(r))
    ents, ring = [], {}
    for fn, raw in load_entries(env):
        rec, body, meta, sigs = parse_entry(raw); ents.append((rec, meta['entry_hash'], sigs))
        for _, name, fp, _ in sigs: ring.setdefault(name, fp)
    ents.sort(key=lambda e: int(e[0]['seq']))
    return ents, r['policy'], ring

def _build(seq, prev, kind, body, signers, note, policy, recipients, tps, media_type=None, blob=None):
    """body: str (UTF-8 text, body_encoding raw) or bytes (any file, body_encoding base64 - or detached when blob
    names the file kept in <env>/blobs/). media_type: MIME name; None = text for str, octet-stream for bytes."""
    rec = {'dxs': DXS, 'seq': str(seq), 'addr': addr_of(seq), 'prev': prev, 'kind': kind, 'tps': str(int(tps or time.time())), 'note': note or ''}
    if policy is not None: parse_policy(policy); rec['policy'] = policy
    binary = isinstance(body, (bytes, bytearray))
    data = bytes(body) if binary else body.encode('utf-8')
    mt = media_type if media_type is not None else (OCTET if binary else '')
    _check_type(mt)
    if mt: rec['media_type'] = mt
    if blob is not None:
        _check_blob_name(blob)
        if recipients: raise NotAllowed('detached blobs are not sealed in this version (seal the body inline instead)')
        rec['body_encoding'] = 'detached'
    else: rec['body_encoding'] = 'base64' if binary else 'raw'
    rec['body_size'] = str(len(data)); rec['content_sha256'] = sha256(data)
    if blob is not None: rec['blob'] = blob
    if recipients:
        rec['recipients'] = ','.join(sorted(set(recipients))); rec['body_enc'] = ENC_SEALED
        stored = seal_body(data, rec, recipients)
    else:
        rec['body_enc'] = ENC_PLAIN
        stored = '' if blob is not None else (b64_body(data) if binary else body)
    rec['body_sha256'] = sha256(stored.encode('utf-8'))
    canonical(rec)  # value checks before signing
    sigs = [(role, k['name'], k['fp'], b32(ed_sign(k['seed'], sig_message(role, rec)))) for role, k in signers]
    return rec, stored, sigs

def _put(env, rec, stored, sigs, blob_data=None):
    h = entry_hash(rec)
    if rec.get('blob') and blob_data is not None:
        bp = blob_path(env, rec['blob'])
        if os.path.exists(bp):
            with open(bp, 'rb') as f:
                if f.read() != blob_data: raise FileExistsError(f'a different blob is already stored as {rec["blob"]}')
        else:
            os.makedirs(os.path.dirname(bp), exist_ok=True)
            with open(bp, 'wb') as f: f.write(blob_data)
    _write(os.path.join(env, 'entry.pip', f'e{int(rec["seq"]):02d}-{short_id(h)[:5]}.ent'), render_entry(rec, stored, sigs))
    return h

def new_envelope(env, policy, body, signers, note='genesis', recipients=None, tps=None, media_type=None, blob=None):
    """Genesis entry #0 carries the first policy and must meet it. signers = [(role, key), ...].
    body may be text (str) or a file's bytes; see _build for media_type / blob."""
    if os.path.exists(env): raise FileExistsError(env)
    pol = parse_policy(policy)
    if not satisfiable(pol): raise Closed('a genesis policy that nobody can meet would make an envelope that can never be written')
    rec, stored, sigs = _build(0, 'GENESIS', 'genesis', body, signers, note, policy, recipients, tps, media_type, blob)
    m, w = meets(pol, [(r, k['fp']) for r, k in signers])
    if not m: raise NotAllowed('genesis does not meet its own policy: ' + w)
    os.makedirs(os.path.join(env, 'entry.pip'))
    h = _put(env, rec, stored, sigs, body if blob is not None else None)
    _write_header(env, [(rec, h)], policy, {k['name']: k['fp'] for _, k in signers})
    return rec, h

def append(env, body, signers, note='', kind=None, policy=None, recipients=None, tps=None, force=False, media_type=None, blob=None):
    """Add the next entry. Refuses (NotAllowed / Closed) unless it meets the policy in force; force=True skips the
    writer's own check (tests use it to prove the verifier rejects what the writer would refuse).
    kind defaults to text for text bodies and media for files (bytes, a non-text media_type, or a blob)."""
    if kind is None:
        kind = 'media' if (isinstance(body, (bytes, bytearray)) or blob is not None or
                           (media_type and not media_type.startswith('text/'))) else 'text'
    ents, pol_text, ring = _state(env)
    pol = parse_policy(pol_text)
    if not force:
        if not satisfiable(pol): raise Closed('envelope is closed (sealed shut): no entry can meet its policy')
        m, w = meets(pol, [(r, k['fp']) for r, k in signers])
        if not m: raise NotAllowed('entry does not meet the signing policy: ' + w)
    rec, stored, sigs = _build(len(ents), ents[-1][1], kind, body, signers, note, policy, recipients, tps, media_type, blob)
    h = _put(env, rec, stored, sigs, body if blob is not None else None)
    for _, k in signers: ring.setdefault(k['name'], k['fp'])
    _write_header(env, [(e[0], e[1]) for e in ents] + [(rec, h)], policy if kind == 'policy' else pol_text, ring)
    return rec, h

def set_policy(env, policy, signers, note='policy change', tps=None, force=False):
    """A kind: policy entry. It must meet the policy currently in force; the new one governs every later entry."""
    return append(env, '', signers, note, 'policy', policy, None, tps, force)

def close(env, signers, note='sealed shut', tps=None):
    """Closed = a policy no later entry can meet. Recorded in the chain like any other policy change."""
    return set_policy(env, CLOSED_POLICY, signers, note, tps)

def _find(env, seq):
    for fn, raw in load_entries(env):
        rec, body, _, _ = parse_entry(raw)
        if rec['seq'] == str(seq): return rec, body
    raise KeyError(seq)

def read_content(env, seq, rcpt=None):
    """(content bytes, media_type) of one entry, decoded and checked against body_size / content_sha256 (dxs 2).
    Sealed bodies need rcpt; this is where a recipient checks content_sha256. Raises ContentMismatch, NotAllowed,
    FileNotFoundError for a missing detached blob."""
    rec, body = _find(env, seq)
    if rec['dxs'] == '1': return open_body(rec, body, rcpt, raw=True), ''
    enc = rec.get('body_encoding') or 'raw'
    if rec['body_enc'] == ENC_SEALED: data = open_body(rec, body, rcpt, raw=True)
    elif enc == 'detached':
        with open(blob_path(env, rec['blob']), 'rb') as f: data = f.read()
    elif enc == 'base64': data = b64_unbody(body)
    else: data = body.encode('utf-8')
    check_content(rec, data)
    return data, rec.get('media_type', '')

def read_body(env, seq, rcpt=None):
    """Text entries come back as str (as before); anything else as bytes."""
    rec, _ = _find(env, seq)
    data, _ = read_content(env, seq, rcpt)
    return data.decode('utf-8') if rec['dxs'] == '1' or rec.get('body_encoding', 'raw') in ('', 'raw') else data

# ---------- CLI ----------
def load_recipient(path):
    """DEMO X25519 key file (maker: / x25519_secret_hex:). Never prints the secret."""
    with open(path, encoding='utf-8') as f:
        kv = dict(l.split(': ', 1) for l in f.read().splitlines() if ': ' in l and not l.startswith('#'))
    return recipient(kv['maker'].strip(), bytes.fromhex(kv['x25519_secret_hex'].strip()))

def _file_body(path, media_type):
    """A file's content for an entry: UTF-8 text with LF only stays readable text; anything else goes in as bytes."""
    with open(path, 'rb') as f: data = f.read()
    mt = media_type or guess_type(path)
    if mt.startswith('text/') and b'\r' not in data and not data.startswith(b'\xef\xbb\xbf'):
        try: return data.decode('utf-8'), mt
        except UnicodeDecodeError: pass
    return data, mt

def print_check(r):
    print(f'.dxe seal verify  ({r["engine"]})  {r["name"]}')
    for e in r['entries']:
        mark = 'X ' if e['problems'] else 'OK'
        media = f'  [{e.get("media_type") or "text"}: {e["content"]}]' if e.get('content') else ''
        print(f'  {mark} #{e["seq"]:<3} {e["addr"]:<10} {e["kind"]:<8} ' + ', '.join(f'{s["role"]}:{s["name"]}={s["status"]}' for s in e['sigs']) + media)
        if e['problems']: print('     BROKEN: ' + '; '.join(e['problems'])); print('     everything after this point can no longer be trusted.')
    for p in r['problems']: print('  X ' + p)
    for n in r['notes']: print('  note: ' + n)
    if r['state']: print(f'  policy: {r["state"]}')
    print('RESULT: ' + r['result'])
    return 0 if r['status'] == 'intact' else 1

def main(argv):
    if len(argv) == 2 and argv[1] not in ('-h', '--help', 'verify', 'seal', 'append', 'extract'):
        return print_check(check(argv[1]))           # old form: dxe_seal.py <envelope.dxe>
    ap = argparse.ArgumentParser(prog='dxe_seal.py', description='DXE Seal: verify, seal, append, extract. DEMO keys only.')
    sub = ap.add_subparsers(dest='cmd', required=True)
    v = sub.add_parser('verify'); v.add_argument('env')
    for name in ('seal', 'append'):
        w = sub.add_parser(name, help='seal = new envelope (genesis); append = next entry')
        w.add_argument('env'); w.add_argument('--file', help='any file; media type guessed from the extension')
        w.add_argument('--text', help='a line of text instead of a file')
        w.add_argument('--type', dest='media_type', help='override the media type, e.g. image/png')
        w.add_argument('--detached', metavar='NAME', nargs='?', const='', help='keep the file in <env>\\blobs\\ (NAME defaults to the file name)')
        w.add_argument('--author', action='append', default=[], help='DEMO key file (maker:/seed_hex:)')
        w.add_argument('--generator', action='append', default=[], help='DEMO key file')
        w.add_argument('--to', action='append', default=[], help='x25519:<b32> recipient fingerprint (seals the body)')
        w.add_argument('--note', default=''); w.add_argument('--policy', help='seal only; default: these authors + generators, 1 each')
    x = sub.add_parser('extract', help='write an entry\'s decoded content back out as a file')
    x.add_argument('env'); x.add_argument('seq', type=int); x.add_argument('out', nargs='?')
    x.add_argument('--key', help='DEMO recipient key file (maker:/x25519_secret_hex:) for a sealed body')
    a = ap.parse_args(argv[1:])
    if a.cmd == 'verify': return print_check(check(a.env))
    try:
        if a.cmd == 'extract':
            data, mt = read_content(a.env, a.seq, load_recipient(a.key) if a.key else None)
            out = a.out or f'entry{a.seq:02d}{TYPE_EXT.get(mt or "text/plain", ".bin")}'
            with open(out, 'wb') as f: f.write(data)
            print(f'wrote {out} ({len(data)} bytes, {mt or "text"}, content_sha256 checked)')
            if not can_show(mt): print(f"note: can't show this format ({mt}); the bytes are extracted as they were sealed.")
            return 0
        if (a.file is None) == (a.text is None): ap.error('give exactly one of --file or --text')
        body, mt = (a.text, a.media_type) if a.text is not None else _file_body(a.file, a.media_type)
        blob = None
        if a.detached is not None:
            if a.file is None: ap.error('--detached needs --file')
            blob = a.detached or os.path.basename(a.file)
            with open(a.file, 'rb') as f: body = f.read()
        signers = [('author', load_key(p)) for p in a.author] + [('generator', load_key(p)) for p in a.generator]
        if not signers: ap.error('at least one --author or --generator key is needed')
        if a.cmd == 'seal':
            pol = a.policy or make_policy([k['fp'] for r, k in signers if r == 'author'] or 'any', 1 if a.author else 0,
                                          [k['fp'] for r, k in signers if r == 'generator'] or 'any', 1 if a.generator else 0)
            rec, h = new_envelope(a.env, pol, body, signers, a.note or 'genesis', a.to or None, media_type=mt, blob=blob)
        else:
            rec, h = append(a.env, body, signers, a.note, recipients=a.to or None, media_type=mt, blob=blob)
        print(f'wrote #{rec["seq"]} {addr_of(int(rec["seq"]))} {rec["kind"]} {rec.get("media_type") or "text"} '
              f'{rec["body_size"]} bytes ({rec["body_encoding"]}{", sealed" if rec.get("recipients") else ""})  entry_hash {h}')
        return 0
    except (NotAllowed, Malformed, ContentMismatch, FileNotFoundError, FileExistsError, KeyError) as e:
        print(f'refused: {type(e).__name__}: {e}'); return 1

if __name__ == '__main__':
    sys.exit(main(sys.argv))
