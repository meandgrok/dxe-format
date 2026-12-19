# Seal v1 tests (+ dxs 2 media tests from test_15 on). DEMO keys only: derived in-memory from fixed labels, never written to disk, never printed.
# Run: python tests/test_dxe_seal.py      (envelopes are built in a throwaway temp folder)
import os, sys, io, shutil, tempfile, hashlib, struct, zlib, contextlib, unittest
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # seal/ folder
sys.path.insert(0, HERE)
import dxe_seal as S, crypt_pure as C
from dxe_common import ed_pub, key_fp

def demo_ed(name):
    seed = hashlib.sha256(b'DXE DEMO KEY - not for real use - ed25519 - ' + name.encode()).digest()
    return {'name': name, 'seed': seed, 'pub': ed_pub(seed), 'fp': key_fp(ed_pub(seed))}
def demo_x(name):
    return S.recipient(name, hashlib.sha256(b'DXE DEMO KEY - not for real use - x25519 - ' + name.encode()).digest())

KIT, COL, MIRA, HELPER = demo_ed('example-author'), demo_ed('example-collab'), demo_ed('mira.ide'), demo_ed('example-helper')
X_KIT, X_COL = demo_x('example-author'), demo_x('example-collab')
POL = S.make_policy([KIT['fp']], 1, [MIRA['fp']], 1)          # one author from {example-author} + one generator from {mira.ide}
BOTH = [('author', KIT), ('generator', MIRA)]
T0 = 1793318400  # fixed tps so runs are comparable

def ent_path(env, seq):
    return [os.path.join(env, 'entry.pip', f) for f in os.listdir(os.path.join(env, 'entry.pip')) if f.startswith(f'e{seq:02d}-')][0]
def rd(path):
    with open(path, 'rb') as f: return f.read()
def wr(path, b):
    with open(path, 'wb') as f: f.write(b)
def edit(path, old, new):
    raw = rd(path).decode('utf-8'); assert old in raw, old
    wr(path, raw.replace(old, new, 1).encode('utf-8'))
def tiny_png(w=3, h=2):
    """A real, valid PNG built in memory (RGB, w x h)."""
    def chunk(tag, data): return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)
    raw = b''.join(b'\x00' + b''.join(bytes((x * 80, y * 120, 200)) for x in range(w)) for y in range(h))
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')
PNG = tiny_png()
def resign(env, seq, mutate):
    """A key holder edits a signed field of entry seq and re-signs it, so only the media rules can catch it."""
    p = ent_path(env, seq); rec, body, meta, _ = S.parse_entry(rd(p).decode('utf-8')); mutate(rec); os.remove(p)
    S._put(env, rec, body, [(r, k['name'], k['fp'], S.b32(S.ed_sign(k['seed'], S.sig_message(r, rec)))) for r, k in BOTH])
def hash_of(env, seq): return S.entry_hash(S.parse_entry(rd(ent_path(env, seq)).decode('utf-8'))[0])

class Seal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='dxe-seal-'); self.env = os.path.join(self.tmp, 'demo.dxe')
        S.new_envelope(self.env, POL, 'Genesis: DEMO envelope for Seal v1.', BOTH, tps=T0)
    def tearDown(self): shutil.rmtree(self.tmp, ignore_errors=True)
    def ok(self, env=None):
        r = S.check(env or self.env); self.assertEqual(r['status'], 'intact', S.why(r)); return r
    def bad(self, needle, env=None):
        r = S.check(env or self.env); self.assertEqual(r['status'], 'tampered'); self.assertIn(needle, S.why(r)); return r

    def test_00_crypto_vectors(self):
        h = bytes.fromhex
        self.assertEqual(C.x25519_shared(h('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'),
            h('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')).hex(),
            '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')            # RFC 7748 6.1
        pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        o = C.aead_seal(bytes(range(0x80, 0xa0)), h('070000004041424344454647'), pt, h('50515253c0c1c2c3c4c5c6c7'))
        self.assertEqual(o[-16:].hex(), '1ae10b594f09e26a7e902ecbd0600691')               # RFC 8439 2.8.2

    def test_01_round_trip(self):
        S.append(self.env, 'plain line one', BOTH, 'first', tps=T0 + 1)
        S.append(self.env, 'secret line two', BOTH, 'sealed to example-author', recipients=[X_KIT['fp']], tps=T0 + 2)
        r = self.ok()
        self.assertEqual([e['addr'] for e in r['entries']], ['aleph0.00', 'aleph0.01', 'aleph0.02'])
        self.assertEqual(r['state'], 'open')
        self.assertTrue(all(s['status'] == 'valid' and s['counted'] for e in r['entries'] for s in e['sigs']))
        self.assertEqual({s['role'] for s in r['entries'][2]['sigs']}, {'author', 'generator'})
        self.assertEqual(S.read_body(self.env, 1), 'plain line one')
        self.assertEqual(S.read_body(self.env, 2, X_KIT), 'secret line two')
        raw = rd(ent_path(self.env, 2)).decode('utf-8')
        self.assertNotIn('secret line two', raw)                                           # body hidden
        self.assertIn('note: sealed to example-author', raw); self.assertIn('recipients: ' + X_KIT['fp'], raw)  # header readable
        self.assertIn('head_recipients: ' + X_KIT['fp'], rd(os.path.join(self.env, 'header.meta')).decode('utf-8'))

    def test_02_tamper_earlier_entry_breaks_chain(self):
        S.append(self.env, 'one', BOTH, 'first', tps=T0 + 1); S.append(self.env, 'two', BOTH, 'second', tps=T0 + 2)
        p = ent_path(self.env, 1); keep = rd(p)
        edit(p, 'note: first', 'note: FIRST'); self.bad('#1: entry_hash does not match')
        wr(p, keep); self.ok()
        # a key holder rewrites #1 cleanly and re-signs it: #1 verifies, but #2 no longer links to it
        os.remove(p); rec, stored, sigs = S._build(1, hash_of(self.env, 0), 'text', 'one (rewritten)', BOTH, 'first', None, None, T0 + 1)
        S._put(self.env, rec, stored, sigs)
        r = self.bad('#2: prev does not match'); self.assertFalse(r['entries'][1]['problems'])

    def test_03_signing_policy_enforced(self):
        with self.assertRaises(S.NotAllowed): S.append(self.env, 'x', [('author', KIT)], 'no generator')
        with self.assertRaises(S.NotAllowed): S.append(self.env, 'x', [('author', COL), ('generator', MIRA)], 'author not in set')
        with self.assertRaises(S.NotAllowed): S.append(self.env, 'x', [('author', MIRA), ('generator', KIT)], 'roles the wrong way round')
        S.append(self.env, 'x', [('author', KIT), ('generator', MIRA), ('generator', HELPER)], 'extra signer', tps=T0 + 1)
        r = self.ok(); extra = [s for s in r['entries'][1]['sigs'] if s['name'] == 'example-helper'][0]
        self.assertEqual((extra['status'], extra['counted']), ('valid', False))            # valid, but not counted
        S.append(self.env, 'y', [('author', KIT)], 'forced', tps=T0 + 2, force=True)       # writer bypassed...
        self.bad('#2: does not meet the signing policy: needs 1 generator')               # ...verifier still refuses

    def test_04_sealed_shut_refuses(self):
        S.append(self.env, 'last words', BOTH, 'before close', tps=T0 + 1)
        S.close(self.env, BOTH, tps=T0 + 2)
        r = self.ok(); self.assertEqual(r['state'], 'closed'); self.assertEqual(r['policy'], S.CLOSED_POLICY)
        with self.assertRaises(S.Closed): S.append(self.env, 'after', BOTH, 'too late')
        with self.assertRaises(S.Closed): S.set_policy(self.env, POL, BOTH)               # can't re-open either
        S.append(self.env, 'after', BOTH, 'forced past close', tps=T0 + 3, force=True)
        self.bad('#3: envelope is closed')

    def test_05_wrong_recipient_cannot_decrypt(self):
        S.append(self.env, 'for example-author only', BOTH, 'sealed', recipients=[X_KIT['fp']], tps=T0 + 1)
        with self.assertRaises(S.NotAllowed): S.read_body(self.env, 1, X_COL)             # not on the to: list
        imposter = dict(X_COL, fp=X_KIT['fp'], pub=X_KIT['pub'])                          # claims example-author's key, holds collab's secret
        with self.assertRaises(S.NotAllowed): S.read_body(self.env, 1, imposter)
        self.assertEqual(S.read_body(self.env, 1, X_KIT), 'for example-author only')
        S.append(self.env, 'for both', BOTH, 'two recipients', recipients=[X_KIT['fp'], X_COL['fp']], tps=T0 + 2)
        self.assertEqual(S.read_body(self.env, 2, X_COL), 'for both'); self.ok()

    def test_06_role_swap_invalidates(self):
        S.append(self.env, 'z', BOTH, 'swap me', tps=T0 + 1)
        p = ent_path(self.env, 1)
        edit(p, f'sig: author example-author {KIT["fp"]}', f'sig: generator example-author {KIT["fp"]}')
        r = self.bad('#1: generator signature by example-author is INVALID')
        # also try re-labelling both: author<->generator
        edit(p, f'sig: generator mira.ide {MIRA["fp"]}', f'sig: author mira.ide {MIRA["fp"]}')
        self.bad('author signature by mira.ide is INVALID')

    def test_07_policy_change_by_valid_entry(self):
        new = S.make_policy([KIT['fp'], COL['fp']], 1, [HELPER['fp']], 1)
        S.set_policy(self.env, new, BOTH, 'example-helper takes over generating; collab may author', tps=T0 + 1)
        r = self.ok(); self.assertEqual(r['policy'], new); self.assertEqual(r['entries'][1]['kind'], 'policy')
        with self.assertRaises(S.NotAllowed): S.append(self.env, 'old gen', BOTH, 'mira no longer counts')
        S.append(self.env, 'new gen', [('author', COL), ('generator', HELPER)], 'under new policy', tps=T0 + 2)
        self.ok()

    def test_08_policy_change_by_invalid_entry_rejected(self):
        grab = S.make_policy('any', 1, 'any', 0)
        with self.assertRaises(S.NotAllowed): S.set_policy(self.env, grab, [('author', COL)], 'takeover')
        S.set_policy(self.env, grab, [('author', COL)], 'takeover', tps=T0 + 1, force=True)
        r = self.bad('#1: does not meet the signing policy'); self.assertEqual(r['policy'], POL)   # old policy still in force
        os.remove(ent_path(self.env, 1)); self.ok()

    def test_09_pip_address_recomputed(self):
        g = hash_of(self.env, 0)
        rec = {'dxs': '1', 'seq': '1', 'addr': 'aleph0.07', 'prev': g, 'kind': 'text', 'tps': str(T0 + 1), 'note': 'wrong address',
               'body_enc': 'plain', 'body_sha256': hashlib.sha256(b'hi').hexdigest()}
        sigs = [(r, k['name'], k['fp'], S.b32(S.ed_sign(k['seed'], S.sig_message(r, rec)))) for r, k in BOTH]
        S._put(self.env, rec, 'hi', sigs)                                                  # validly signed, wrong address
        r = self.bad('#1: address aleph0.07 does not match entry 1 (should be aleph0.01)')
        self.assertEqual([s['status'] for s in r['entries'][1]['sigs']], ['valid', 'valid'])
        os.remove(ent_path(self.env, 1)); rec['addr'] = 'aleph0.01'
        S._put(self.env, rec, 'hi', [(r_, k['name'], k['fp'], S.b32(S.ed_sign(k['seed'], S.sig_message(r_, rec)))) for r_, k in BOTH])
        self.ok()

    def test_10_canonical_bytes_exact(self):
        rec = {'dxs': '1', 'seq': '0', 'addr': 'aleph0.00', 'prev': 'GENESIS', 'kind': 'genesis', 'tps': '1', 'note': 'n',
               'policy': 'authors=any;need_author=1;generators=any;need_generator=0', 'body_enc': 'plain', 'body_sha256': 'ab'}
        self.assertEqual(S.canonical(rec), b'dxe-seal/1\ndxs=1\nseq=0\naddr=aleph0.00\nprev=GENESIS\nkind=genesis\ntps=1\nnote=n\n'
                         b'policy=authors=any;need_author=1;generators=any;need_generator=0\nrecipients=\nbody_enc=plain\nbody_sha256=ab\n')
        self.assertEqual(S.sig_message('author', rec)[:28], b'dxe-seal/1 sig\nrole=author\nd')
        with self.assertRaises(S.Malformed): S.canonical(dict(rec, note='two\nlines'))
        with self.assertRaises(S.Malformed): S.parse_policy('authors=any;need_author=0;generators=any;need_generator=0')
        with self.assertRaises(S.Malformed): S.parse_policy(f'authors={KIT["fp"]},{COL["fp"]};need_author=1;generators=any;need_generator=1'
                                                            if KIT['fp'] > COL['fp'] else f'authors={COL["fp"]},{KIT["fp"]};need_author=1;generators=any;need_generator=1')

    def test_11_unsigned_extra_header_field_refused(self):
        S.append(self.env, 'q', BOTH, 'plain', tps=T0 + 1)
        edit(ent_path(self.env, 1), 'note: plain\n', 'note: plain\nowner: someone-else\n')
        self.bad('unknown header field owner')

    def test_12_same_key_different_roles_in_different_envelopes(self):
        e2 = os.path.join(self.tmp, 'other.dxe')
        S.new_envelope(e2, S.make_policy([MIRA['fp']], 1, [KIT['fp']], 1), 'roles flipped', [('author', MIRA), ('generator', KIT)], tps=T0)
        self.ok(e2); self.ok()

    def test_13_genesis_rules(self):
        with self.assertRaises(S.Closed): S.new_envelope(os.path.join(self.tmp, 'c.dxe'), S.CLOSED_POLICY, 'x', BOTH)
        with self.assertRaises(S.NotAllowed): S.new_envelope(os.path.join(self.tmp, 'd.dxe'), POL, 'x', [('author', KIT)])
        edit(ent_path(self.env, 0), 'kind: genesis', 'kind: text'); self.bad('#0:')

    def test_14_v3_verifier_sees_newer(self):
        try: import dxe_verify
        except ImportError: self.skipTest('dxe_verify not beside this file')
        self.assertEqual(dxe_verify.check(self.env)['status'], 'newer')

    # ---------- dxs 2: media ----------
    def test_15_png_round_trip_open(self):
        S.append(self.env, PNG, BOTH, 'boxman sketch', media_type='image/png', tps=T0 + 1)
        r = self.ok(); e = r['entries'][1]
        self.assertEqual((e['kind'], e['media_type'], e['content']), ('media', 'image/png', 'checked'))
        rec = S.parse_entry(rd(ent_path(self.env, 1)).decode('utf-8'))[0]
        self.assertEqual((rec['dxs'], rec['body_encoding'], rec['body_size']), ('2', 'base64', str(len(PNG))))
        self.assertEqual(rec['content_sha256'], hashlib.sha256(PNG).hexdigest())
        self.assertNotEqual(rec['body_sha256'], rec['content_sha256'])                    # stored base64 vs decoded file
        self.assertEqual(S.read_content(self.env, 1), (PNG, 'image/png'))
        self.assertEqual(S.read_body(self.env, 1), PNG)
        self.assertTrue(S.canonical(rec).startswith(b'dxe-seal/2\n') and S.canonical(rec).count(b'\n') == 17)
        self.assertFalse(r['notes'])                                                       # png is a showable type

    def test_16_png_round_trip_sealed(self):
        S.append(self.env, PNG, BOTH, 'sealed sketch', media_type='image/png', recipients=[X_KIT['fp']], tps=T0 + 1)
        r = self.ok(); self.assertTrue(r['entries'][1]['content'].startswith('sealed'))    # anyone: body_sha256 + sigs
        raw = rd(ent_path(self.env, 1)).decode('utf-8'); rec = S.parse_entry(raw)[0]
        self.assertNotIn(S.b64_body(PNG)[:40], raw)
        data, mt = S.read_content(self.env, 1, X_KIT)                                      # recipient: content_sha256
        self.assertEqual((data, mt), (PNG, 'image/png'))
        self.assertEqual(hashlib.sha256(data).hexdigest(), rec['content_sha256'])
        with self.assertRaises(S.NotAllowed): S.read_content(self.env, 1, X_COL)
        with self.assertRaises(S.NotAllowed): S.read_content(self.env, 1)
        # a signer who signs the wrong content_sha256: the chain verifies, the recipient catches it after decrypting
        resign(self.env, 1, lambda rec: rec.update(content_sha256='0' * 64)); self.ok()
        with self.assertRaises(S.ContentMismatch): S.read_content(self.env, 1, X_KIT)

    def test_17_relabeled_media_type_fails(self):
        with self.assertRaises(S.Malformed): S.append(self.env, PNG, BOTH, 'bad', media_type='Image/PNG')
        S.append(self.env, PNG, BOTH, 'png', media_type='image/png', tps=T0 + 1)
        edit(ent_path(self.env, 1), 'media_type: image/png', 'media_type: video/mp4')
        r = self.bad('#1: entry_hash does not match')
        self.assertEqual([s['status'] for s in r['entries'][1]['sigs']], ['INVALID', 'INVALID'])
        e = ent_path(self.env, 1); raw = rd(e).decode('utf-8')                            # also fix up entry_hash: sigs still fail
        rec = S.parse_entry(raw)[0]; wr(e, raw.replace(raw.split('entry_hash: ')[1][:64], S.entry_hash(rec)).encode())
        self.bad('#1: author signature by example-author is INVALID')

    def test_18_swapped_detached_blob_fails(self):
        big = bytes(range(256)) * 64
        S.append(self.env, big, BOTH, 'big clip', media_type='video/mp4', blob='boxman-walk.mp4', tps=T0 + 1)
        r = self.ok(); self.assertEqual(r['entries'][1]['content'], 'checked')
        rec, body, _, _ = S.parse_entry(rd(ent_path(self.env, 1)).decode('utf-8'))
        self.assertEqual((body, rec['body_encoding'], rec['blob'], rec['body_size']), ('', 'detached', 'boxman-walk.mp4', str(len(big))))
        bp = os.path.join(self.env, 'blobs', 'boxman-walk.mp4'); self.assertEqual(rd(bp), big)
        self.assertEqual(S.read_content(self.env, 1)[0], big)
        wr(bp, big[:-1] + b'X')                                                            # same size, different bytes
        self.bad('#1: detached blob boxman-walk.mp4: content does not match content_sha256')
        with self.assertRaises(S.ContentMismatch): S.read_content(self.env, 1)
        wr(bp, big + b'!'); self.bad('content is 16385 bytes, body_size says 16384')
        wr(bp, big); self.ok()
        with self.assertRaises(S.Malformed): S.append(self.env, big, BOTH, 'x', blob='../escape.mp4')

    def test_19_missing_blob_reported_signatures_still_checked(self):
        S.append(self.env, PNG, BOTH, 'detached png', media_type='image/png', blob='sketch.png', tps=T0 + 1)
        os.remove(os.path.join(self.env, 'blobs', 'sketch.png'))
        r = self.ok(); e = r['entries'][1]
        self.assertEqual(e['content'], 'blob missing'); self.assertEqual(r['missing_blobs'], [1])
        self.assertEqual([s['status'] for s in e['sigs']], ['valid', 'valid'])
        self.assertIn('detached blob sketch.png is missing', ' '.join(r['notes'])); self.assertIn('blob(s) missing', r['result'])
        with self.assertRaises(FileNotFoundError): S.read_content(self.env, 1)
        edit(ent_path(self.env, 1), 'note: detached png', 'note: changed')                # signatures are still checked
        self.bad('#1: entry_hash does not match')

    def test_20_unknown_type_verifies_cant_show(self):
        data = b'BOXMAN-RIG\x00\x01\x02 not a format anyone here can display'
        S.append(self.env, data, BOTH, 'rig', media_type='application/x-boxman-rig', tps=T0 + 1)
        r = self.ok(); self.assertEqual(r['entries'][1]['content'], 'checked')
        self.assertIn("#1: valid, can't show this format (application/x-boxman-rig)", ' '.join(r['notes']))
        self.assertEqual(S.read_content(self.env, 1), (data, 'application/x-boxman-rig'))
        out = io.StringIO()
        with contextlib.redirect_stdout(out): self.assertEqual(S.main(['dxe_seal.py', 'verify', self.env]), 0)
        self.assertIn("can't show this format", out.getvalue())

    def test_21_dxs1_entries_still_verify_and_cant_smuggle_media(self):
        g = hash_of(self.env, 0)
        rec = {'dxs': '1', 'seq': '1', 'addr': 'aleph0.01', 'prev': g, 'kind': 'text', 'tps': str(T0 + 1), 'note': 'old style',
               'body_enc': 'plain', 'body_sha256': hashlib.sha256(b'old').hexdigest()}
        S._put(self.env, rec, 'old', [(r, k['name'], k['fp'], S.b32(S.ed_sign(k['seed'], S.sig_message(r, rec)))) for r, k in BOTH])
        r = self.ok(); self.assertEqual(S.read_body(self.env, 1), 'old')
        self.assertTrue(S.canonical(rec).startswith(b'dxe-seal/1\n') and S.canonical(rec).count(b'\n') == 12)
        S.append(self.env, 'new text', BOTH, 'v2 text', tps=T0 + 2); self.ok()             # mixed chain is fine
        self.assertEqual(S.read_body(self.env, 2), 'new text')
        edit(ent_path(self.env, 1), 'note: old style\n', 'note: old style\nmedia_type: image/png\n')
        self.bad('not signed in dxs 1')

    def test_22_cli_file_in_extract_out(self):
        keys = os.path.join(self.tmp, 'keys'); os.makedirs(keys)
        for n, k in (('a', KIT), ('g', MIRA)):
            with open(os.path.join(keys, n), 'w', encoding='utf-8', newline='\n') as f: f.write(f'maker: {k["name"]}\nseed_hex: {k["seed"].hex()}\n')
        with open(os.path.join(keys, 'x'), 'w', encoding='utf-8', newline='\n') as f:
            f.write(f'maker: example-author\nx25519_secret_hex: {X_KIT["secret"].hex()}\n')
        src = os.path.join(self.tmp, 'sketch.png'); wr(src, PNG)
        k = ['--author', os.path.join(keys, 'a'), '--generator', os.path.join(keys, 'g')]
        env = os.path.join(self.tmp, 'cli.dxe'); q = io.StringIO()
        with contextlib.redirect_stdout(q):
            self.assertEqual(S.main(['x', 'seal', env, '--file', src] + k), 0)
            self.assertEqual(S.main(['x', 'append', env, '--file', src, '--to', X_KIT['fp']] + k), 0)
            self.assertEqual(S.main(['x', 'append', env, '--file', src, '--type', 'application/x-raw-sketch', '--detached'] + k), 0)
            for seq in (0, 2): self.assertEqual(S.main(['x', 'extract', env, str(seq), os.path.join(self.tmp, f'out{seq}.png')]), 0)
            self.assertEqual(S.main(['x', 'extract', env, '1', os.path.join(self.tmp, 'out1.png'), '--key', os.path.join(keys, 'x')]), 0)
            self.assertEqual(S.main(['x', 'extract', env, '1', os.path.join(self.tmp, 'nope.png')]), 1)   # sealed, no key
        for seq in (0, 1, 2): self.assertEqual(rd(os.path.join(self.tmp, f'out{seq}.png')), PNG)
        self.assertEqual(S.parse_entry(rd(ent_path(env, 0)).decode('utf-8'))[0]['media_type'], 'image/png')     # guessed
        self.assertEqual(S.parse_entry(rd(ent_path(env, 2)).decode('utf-8'))[0]['media_type'], 'application/x-raw-sketch')
        self.assertNotIn(KIT['seed'].hex(), q.getvalue()); self.assertNotIn(X_KIT['secret'].hex(), q.getvalue())
        self.ok(env)

if __name__ == '__main__':
    unittest.main(verbosity=2)
