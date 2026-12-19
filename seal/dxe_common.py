# Shared .dxe helpers: hashing, word-names, ids, signing. Stdlib only.
# v3 (dxe-lab): UTF-8 everywhere, files closed, v3 line_hash, block keyring reader. v2 behaviour unchanged.
import hashlib, base64, json
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    def ed_pub(seed): 
        from cryptography.hazmat.primitives import serialization as s
        return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    def ed_sign(seed, m): return Ed25519PrivateKey.from_private_bytes(seed).sign(m)
    def ed_verify(pub, m, sig):
        try: Ed25519PublicKey.from_public_bytes(pub).verify(sig, m); return True
        except Exception: return False
    ENGINE = 'cryptography'
except ImportError:
    import ed25519_pure as _e
    ed_pub, ed_sign, ed_verify = _e.public_key, _e.sign, _e.verify
    ENGINE = 'pure-python (stdlib)'

# 256 short words: one byte of the hash -> one word. Five words = a dx name.
WORDS = """paper can rope mint fog won records house cat smile fold take rose nine flower hop
bubble hold sans tip shatter cup multi narrow glass ink moon tea lamp key door mirror
alice rabbit clock card queen heart spade club diamond crown thorn petal stem seed root
leaf bark moss fern pine oak ash elm wren crow owl moth bee ant silk lace wool thread
needle pin box jar bell drum harp flute song poem verse rhyme word page book shelf
cabinet drawer map compass star comet orbit tide wave shell pearl coral salt sand stone
brick tower bridge gate path road field hill river lake rain snow frost cloud wind storm
spark flame ember smoke candle wick wax honey milk bread plum pear fig lime peach berry
apple cherry olive pepper sugar spice velvet satin cotton linen ribbon button zipper
locket ring chain charm coin token ticket stamp letter envelope parcel ledger quill
chalk paint brush canvas frame lens prism echo whisper hush murmur riddle cipher secret
vault chip pip rom disk wire signal pixel glitch static dream sleep wake dawn dusk noon
night shadow ghost spirit myth legend fable saga tale story pebble paw whisker tail purr
fur nose ear eye hand foot knee bone skin blood breath voice laugh tear kiss hug wink
nod bow dance spin leap run walk swim fly climb fall rise turn bend twist knot loop
curl wrap seal mark sign trace print copy fork branch twig vine bloom sky sea opal amber jade ruby onyx iris lily daisy violet hazel cedar willow maple""".split()
assert len(WORDS) >= 256, len(WORDS)
WORDS = list(dict.fromkeys(WORDS))[:256]; assert len(WORDS) == 256, len(WORDS)

def sha256(b): return hashlib.sha256(b).hexdigest()
def b32(b): return base64.b32encode(b).decode().lower().rstrip('=')   # a-z2-7: URL + filename safe
def word_name(hexhash): return '-'.join(WORDS[x] for x in bytes.fromhex(hexhash)[:5])
def short_id(hexhash): return b32(bytes.fromhex(hexhash))[:10]
def key_fp(pub): return 'ed25519:' + b32(pub)

def line_hash(rec):
    """The fingerprint of one version: parent + content + metadata, in a fixed order."""
    fields = ['parent', 'version', 'maker', 'maker_key', 'tps', 'note', 'content_sha256']
    canon = '\n'.join(f'{k}={rec[k]}' for k in fields)
    return sha256(canon.encode())

def write_chg(path, rec, content):
    head = '\n'.join(f'{k}: {rec[k]}' for k in rec)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(head + '\n<---\n' + content + '\n---@\n')

def read_text(path):
    with open(path, encoding='utf-8') as f: return f.read()

def parse_chg(raw):
    head, body = raw.split('\n<---\n', 1)
    content = body.rsplit('\n---@', 1)[0]
    rec = dict(l.split(': ', 1) for l in head.splitlines() if ': ' in l)
    return rec, content

def read_chg(path): return parse_chg(read_text(path))

# ---- v3 ----
KNOWN_DXE = 3
V2_FIELDS = ['parent', 'version', 'maker', 'maker_key', 'tps', 'note', 'content_sha256']
V3_FIELDS = V2_FIELDS + ['kind', 'rule', 'get_me_too']

def line_hash_v3(rec):
    """v3: the v2 fields plus kind, rule, get_me_too (absent -> empty string), same k=v\n form."""
    return sha256('\n'.join(f'{k}={rec.get(k, "")}' for k in V3_FIELDS).encode())

def is_v3_line(rec): return 'kind' in rec

def line_hash_for(rec, fmt):
    """fmt = header dxe number (2 if absent). In a dxe: 3 file, lines carrying kind: use the v3 hash;
    lines without it are legacy v2 lines from before the file was upgraded."""
    return line_hash_v3(rec) if fmt >= 3 and is_v3_line(rec) else line_hash(rec)

def split_pip(raw):
    head, rest = raw.split('\n<---\n', 1) if '\n<---\n' in raw else ('', raw)
    top = dict(l.split(': ', 1) for l in head.splitlines() if ': ' in l)
    return top, rest.rsplit('\n---@', 1)[0]

def parse_header(raw):
    """Returns (top, fields, keyring, fmt). keyring is read as a block: 'keyring:' then indented 'name: ed25519:<key>'."""
    top, body = split_pip(raw)
    fields, keyring, in_ring = {}, {}, False
    for l in body.splitlines():
        if l.startswith(' '):
            if in_ring:
                n, _, k = l.split('#')[0].strip().partition(': ')
                if k.startswith('ed25519:'): keyring[n.strip()] = k.strip()
            continue
        in_ring = l.rstrip() == 'keyring:'
        if ': ' in l: k, v = l.split(': ', 1); fields[k] = v
    try: fmt = int(top.get('dxe', '2').strip())
    except ValueError: fmt = 999
    return top, fields, keyring, fmt

def read_header(path): return parse_header(read_text(path))
