# Verify a .dxe folder: hash chain + signatures + text.mat, and (dxe: 3) the floppy switch + drafts. Stdlib only.
# dxe-lab canonical copy (v3). Importable: check(path) -> dict for a folder OR a packed single-file .dxe;
# check_files(files, name) for an in-memory {relpath: text} map. CLI exit: 0 intact, 1 tampered/rejected, 3 newer format.
import os, sys, glob, base64, json, re, io, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dxe_common import *  # noqa

def _b32d(s): return base64.b32decode(s.upper() + '=' * (-len(s) % 8))
def letter_of(v):
    m = re.match(r'[a-z]+', v or ''); return m.group(0) if m else '?'

def may_seal(s, fp):
    if s.get('locked') == 'final': return False
    ce = s.get('can_edit'); return ce == 'any' or (isinstance(ce, list) and fp in ce)
def may_flip(s, fp):
    if s.get('locked') == 'final': return False
    ce = s.get('can_edit')
    if ce == 'any': return True
    if ce: return fp in ce
    return fp in s.get('locked_by', [])
def mode_of(s):
    if s.get('locked') == 'final': return 'final'
    if s.get('can_edit') == 'any': return 'open'
    return 'maker' if s.get('can_edit') else 'locked'

MAX_PACKED = 40_000_000      # whole packed file / total declared unpacked size
MAX_ENTRY = 2_000_000        # one pip
MAX_ENTRIES = 4096           # entries in one packed file
PIP_TOP = ('header.meta', 'text.mat', 'version.pip', 'meta.xbase')

class Rejected(ValueError): pass

def _wanted(rel):
    return rel in PIP_TOP or re.fullmatch(r'(change\.pip/[^/]+\.chg|draft\.pip/[^/]+\.drf)', rel) is not None

def _unsafe(n):
    return (n == '' or '..' in n or n.startswith(('/', '\\')) or '\\' in n or ':' in n
            or re.match(r'[A-Za-z]:', n) is not None or any(p in ('', '.') for p in n.split('/')))

def _is_symlink(i):
    return ((i.external_attr >> 16) & 0o170000) == 0o120000

def load_folder(path):
    files = {}
    for rel in PIP_TOP:
        p = os.path.join(path, rel)
        if os.path.isfile(p): files[rel] = read_text(p)
    for sub, ext in (('change.pip', '.chg'), ('draft.pip', '.drf')):
        for f in sorted(glob.glob(os.path.join(path, sub, '*' + ext))): files[sub + '/' + os.path.basename(f)] = read_text(f)
    return files

def load_packed(data, max_total=MAX_PACKED, max_entry=MAX_ENTRY, max_entries=MAX_ENTRIES):
    """Packed .dxe (stored zip) -> {relpath: text}, in memory only. data = bytes or a file path. Raises Rejected."""
    if isinstance(data, (str, os.PathLike)):
        if os.path.getsize(data) > max_total: raise Rejected('packed .dxe is over the size cap')
        with open(data, 'rb') as f: data = f.read(max_total + 1)
    if len(data) > max_total: raise Rejected('packed .dxe is over the size cap')
    try: z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError): raise Rejected('not a zip')
    with z:
        infos = z.infolist()
        # every cap and name rule comes from the central directory, before any entry bytes are read
        if len(infos) > max_entries: raise Rejected(f'too many entries ({len(infos)} > {max_entries})')
        if sum(i.file_size for i in infos) > max_total: raise Rejected('packed .dxe unpacks over the size cap')
        if not infos or infos[0].filename != 'dxe': raise Rejected('first entry must be "dxe"')
        names = set()
        for i in infos:
            n = i.filename
            if _unsafe(n) or _unsafe(i.orig_filename): raise Rejected(f'unsafe path {i.orig_filename!r}')
            if n in names: raise Rejected(f'duplicate entry {n}')
            if _is_symlink(i): raise Rejected(f'{n} is a symlink')
            if i.compress_type != zipfile.ZIP_STORED: raise Rejected(f'{n} is compressed (packed .dxe entries must be stored)')
            if i.file_size > max_entry or i.compress_size > max_entry: raise Rejected(f'{n} is over the size cap')
            names.add(n)
        files = {}
        for i in infos:
            try:
                with z.open(i) as f: raw = f.read(i.file_size + 1)   # never more than declared + 1
            except (zipfile.BadZipFile, OSError, ValueError) as e: raise Rejected(f'{i.filename} is unreadable ({e})')
            if len(raw) != i.file_size: raise Rejected(f'{i.filename} is not its declared size')
            if i.filename == 'dxe':
                if not re.fullmatch(rb'dxe/(\d+)', raw.strip()): raise Rejected('bad "dxe" marker')
                files['dxe'] = raw.decode('ascii'); continue
            if not _wanted(i.filename): raise Rejected(f'unexpected entry {i.filename}')
            try: files[i.filename] = raw.decode('utf-8')
            except UnicodeDecodeError: raise Rejected(f'{i.filename} is not UTF-8')
    return files

def check(path):
    name = os.path.basename(path.rstrip('\\/'))
    if os.path.isdir(path): return check_files(load_folder(path), name)
    try: files = load_packed(path)
    except Rejected as e:
        return {'name': name, 'engine': ENGINE, 'fmt': None, 'lines': [], 'problems': [f'not a valid packed .dxe: {e}'], 'notes': [],
                'switch': {}, 'switch_raw': {}, 'packed': True, 'status': 'tampered', 'result': f'REJECTED - not a valid packed .dxe ({e}).'}
    r = check_files(files, name); r['packed'] = True
    return r

def check_files(files, name):
    out = {'name': name, 'engine': ENGINE, 'lines': [], 'problems': [], 'notes': [], 'switch': {}, 'packed': 'dxe' in files}
    top, fields, keyring, fmt = parse_header(files.get('header.meta', ''))
    if 'dxe' in files: fmt = max(fmt, int(files['dxe'].strip()[4:]))
    out['fmt'] = fmt
    if fmt > KNOWN_DXE:
        out.update(status='newer', result=f'newer format (dxe: {fmt}), can\'t check - this verifier knows up to dxe: {KNOWN_DXE}.')
        return out
    recs = {}
    for rel in sorted(k for k in files if k.startswith('change.pip/')):
        rec, content = parse_chg(files[rel]); recs[rec['version']] = (rec, content, rel.split('/', 1)[1])
    order = [l.strip()[len('HASH-LINE/v.'):] for l in files.get('version.pip', '').splitlines() if l.startswith('HASH-LINE/')]
    all_hashes = {r[0].get('line_hash') for r in recs.values()}
    by_hash = {r[0].get('line_hash'): v for v, r in recs.items()}
    ok, prev, seen_v3, rec, st = True, 'GENESIS', False, None, {}
    for ver in order:
        item = {'version': ver, 'problems': []}; out['lines'].append(item); p = item['problems']
        if ver not in recs:
            p.append('no change record for this line'); ok = False; break
        rec, content, fn = recs[ver]; item['file'] = fn
        try:
            v3 = fmt >= 3 and is_v3_line(rec)
            if fmt >= 3 and seen_v3 and not v3: p.append('v2-style line after v3 lines (kind missing)')
            seen_v3 = seen_v3 or v3
            h = line_hash_for(rec, fmt)
            if sha256(content.encode()) != rec['content_sha256']: p.append('content does not match its fingerprint')
            if h != rec['line_hash']: p.append('hash-line does not match the record')
            if rec['parent'] != prev and rec['parent'] not in all_hashes: p.append('parent hash not found (chain broken)')
            if keyring.get(rec['maker']) != rec['maker_key']: p.append('maker key not in header keyring')
            if not ed_verify(_b32d(rec['maker_key'][8:]), h.encode(), _b32d(rec['sig'])): p.append('signature INVALID')
            # floppy switch (only meaningful once rules exist; v2 lines have no kind -> text)
            L, fp, kind = letter_of(ver), rec['maker_key'], rec.get('kind', 'text')
            if L not in st:
                if prev == 'GENESIS' or rec['parent'] == 'GENESIS':
                    st[L] = {'can_edit': [fp]} if v3 else {'can_edit': 'any'}   # new v3 envelope: MAKER; v2 'yes': OPEN
                    first_ok = True
                else:
                    st[L] = {'can_edit': [fp]}; first_ok = True                 # a fork starts its own switch
                if kind == 'rule': st[L] = json.loads(rec['rule'])
            else:
                s = st[L]
                if s.get('locked') == 'final': p.append(f'line after locked: final on {L}')
                elif kind == 'rule':
                    if not may_flip(s, fp): p.append('rule signed by a key not allowed to flip the switch')
                    else: st[L] = json.loads(rec['rule'])
                elif not may_seal(s, fp): p.append(f'sealed by a key not allowed on {L} ({mode_of(s)})')
            if kind not in ('text', 'rule', 'tags'): p.append(f'unknown kind {kind}')
        except Exception as e:
            p.append(f'record is malformed ({type(e).__name__})')
        pv = by_hash.get(rec.get('parent'), 'nothing (genesis)')
        item.update(words=word_name(rec['line_hash']) if re.fullmatch(r'[0-9a-f]{64}', rec.get('line_hash', '')) else '',
                    maker=rec.get('maker', ''), kind=rec.get('kind', 'text'),
                    relation=('fork of ' if letter_of(ver) != letter_of(pv) and pv[0] != 'n' else 'after ') + pv)
        if p: ok = False; break
        prev = rec['line_hash']
    if ok and rec is not None:
        _, tm = split_pip(files.get('text.mat', ''))
        if sha256(tm.encode()) != rec['content_sha256']: ok = False; out['problems'].append('text.mat does not match the newest version')
    for d in sorted(k for k in files if k.startswith('draft.pip/')):
        drec, _ = parse_chg(files[d])
        if drec.get('base_line_hash') not in all_hashes:
            ok = False; out['problems'].append(f'draft {d.split("/", 1)[1]}: base_line_hash points at no real line')
    out['switch'] = {L: mode_of(s) for L, s in st.items()}
    out['switch_raw'] = st
    if ok and rec is not None and fmt >= 3:
        want = st[letter_of(rec['version'])]['can_edit']; ce = fields.get('can_edit', '')
        if not ((want == 'any' and ce in ('any', 'yes')) or (want != 'any' and ce == f'[{", ".join(want)}]')):
            out['notes'].append('header out of date (switch differs from chain)')
    if recs:
        out['genesis'] = recs[min(recs, key=lambda v: recs[v][2])][0].get('dx_name', '')
    out['status'] = 'intact' if ok and out['lines'] else 'tampered'
    out['result'] = 'lineage intact - every line chained and signed.' if out['status'] == 'intact' else 'TAMPERED - lineage broken.'
    return out

def main(argv):
    path = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'example_document.dxe')
    r = check(path)
    print(f'.dxe verify  ({r["engine"]})  {r["name"]}  [dxe: {r["fmt"]}{", packed" if r.get("packed") else ""}]')
    for it in r['lines']:
        if it['problems']:
            print(f'  X v.{it["version"]:<10} {it.get("file", "")}  BROKEN: ' + '; '.join(it['problems']))
            print('    everything after this point can no longer be trusted.')
        else:
            print(f'  OK v.{it["version"]:<10} {it["words"]:<34} by {it["maker"]:<15} {it["kind"]:<5} {it["relation"]}')
    for p in r['problems']: print('  X ' + p)
    for n in r['notes']: print('  note: ' + n)
    for L, m in r['switch'].items(): print(f'  switch {L}: {m}')
    if r.get('genesis'): print(f'  genesis: {r["genesis"]}')
    print('RESULT: ' + r['result'])
    return {'intact': 0, 'tampered': 1, 'newer': 3}[r['status']]

if __name__ == '__main__':
    sys.exit(main(sys.argv))
