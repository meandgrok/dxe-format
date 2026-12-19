# Tests for dxe_write.py. Works only on copies in %TEMP%, DEMO keys only.  python test_dxe_write.py
import os, sys, shutil, tempfile, unittest, zipfile, glob
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # seal/ folder
sys.path.insert(0, HERE)
import dxe_write as W
EX = os.environ.get('DXE_V2_EXAMPLE', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures'))
KL = W.load_key(os.path.join(EX, 'DEMO_keyring', 'example-author.DEMO-private-key.txt'))
CO = W.load_key(os.path.join(EX, 'DEMO_keyring', 'example-collab.DEMO-private-key.txt'))
TEXT = open(os.path.join(EX, 'example_document.dxe', 'text.mat'), encoding='utf-8').read().split('\n<---\n', 1)[1].rsplit('\n---@', 1)[0]

class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='dxe-lab-test-')
        self.env = os.path.join(self.tmp, 'example_document.dxe')
        shutil.copytree(os.path.join(EX, 'example_document.dxe'), self.env)
    def tearDown(self): shutil.rmtree(self.tmp, ignore_errors=True)
    def ok(self, env=None, hdr=True):
        r = W.verify(env or self.env)
        self.assertEqual(r['status'], 'intact', W._why(r))
        if hdr: self.assertNotIn('header out of date (switch differs from chain)', r['notes'])
        return r['switch_raw']
    def bad(self, needle):
        r = W.verify(self.env); self.assertEqual(r['status'], 'tampered')
        self.assertIn(needle, W._why(r)); return r

    def test_00_v2_example_verifies(self):
        r = W.verify(self.env); self.assertEqual((r['status'], r['fmt']), ('intact', 2))
        self.assertEqual([l['version'] for l in r['lines']], ['aleph0.00', 'aleph0.01', 'aleph0.02', 'aleph0.03', 'bet1.04'])
        self.assertEqual(r['switch'], {'aleph': 'open', 'bet': 'maker'})
        self.assertTrue(W.run_v2_verify(self.env)[0])                   # the original v2 verifier agrees

    def test_01_unsealed_drafts_dont_break_verify(self):
        W.add_draft(self.env, TEXT + '\n\nd1', 'example-collab', 'first draft')
        W.add_draft(self.env, TEXT + '\n\nd2', 'example-collab', 'second draft')
        self.assertEqual(len(glob.glob(os.path.join(self.env, 'draft.pip', '*.drf'))), 2)
        self.ok(hdr=False)   # untouched v2 header says 'can_edit: yes' while chain says bet is maker-only
    def test_02_two_drafts_seal_newest(self):
        W.add_draft(self.env, TEXT + '\n\nd1', 'example-collab', 'first draft')
        p2 = W.add_draft(self.env, TEXT + '\n\nd2', 'example-collab', 'second draft')
        r = W.seal(self.env, CO)
        self.assertEqual(r['version'], 'bet1.05'); self.ok()
        self.assertEqual(W.read_draft(p2)[0]['sealed_into'], 'bet1.05')   # kept + marked
        self.assertTrue(W.read_draft(p2)[1].endswith('d2'))
        with self.assertRaises(W.StaleDraft): W.seal(self.env, CO)       # d1 grew from bet1.04, head moved
    def test_03_lock_refuses_collab_unlock_works(self):
        W.set_edit(self.env, KL, 'locked', letter='aleph')           # aleph is open (v2 'yes'), anyone may flip
        W.add_draft(self.env, TEXT + '\nx', 'example-collab', 'try aleph', draft_of='aleph0.04')
        with self.assertRaises(W.NotAllowed): W.seal(self.env, CO)
        with self.assertRaises(W.NotAllowed): W.set_edit(self.env, CO, 'open', letter='aleph')
        W.set_edit(self.env, KL, 'maker', letter='aleph')              # example-author is in locked_by
        with self.assertRaises(W.NotAllowed): W.seal(self.env, CO)      # still maker-only
        W.set_edit(self.env, KL, 'open', letter='aleph')
        with self.assertRaises(W.StaleDraft): W.seal(self.env, CO)      # draft was based on 0.04, head is 0.06
        W.add_draft(self.env, TEXT + '\ny', 'example-collab', 'now open', draft_of='aleph0.06')
        self.assertEqual(W.seal(self.env, CO)['version'], 'aleph0.07'); self.ok()
    def test_04_seal_as_fork_when_not_allowed(self):
        W.add_draft(self.env, TEXT + '\nkl', 'example-author', 'kl on bet')
        with self.assertRaises(W.NotAllowed): W.seal(self.env, KL)      # bet starts maker = collab only
        r = W.seal(self.env, KL, as_fork=True)
        self.assertEqual(r['version'], 'gimel2.05'); st = self.ok()
        self.assertEqual(st['gimel']['can_edit'], [KL['fp']])
    def test_05_final_refuses_everything_on_letter(self):
        W.set_edit(self.env, CO, 'final')                               # bet
        W.add_draft(self.env, TEXT + '\nz', 'example-collab', 'after final')
        for k in (CO, KL):
            with self.assertRaises(W.NotAllowed): W.seal(self.env, k)
            for m in ('open', 'maker', 'locked', 'final'):
                with self.assertRaises(W.NotAllowed): W.set_edit(self.env, k, m)
            with self.assertRaises(W.NotAllowed): W.set_tags(self.env, k, [{'index': 'x'}])
        self.ok()
        self.assertEqual(W.fork(self.env, KL, note='fork of final')['version'], 'gimel2.06')  # v3: forking still allowed
        self.ok()
    def test_06_tamper_fails(self):
        W.add_draft(self.env, TEXT + '\nq', 'example-collab', 'q'); W.seal(self.env, CO)
        f = sorted(glob.glob(os.path.join(self.env, 'change.pip', 'r05-*.chg')))[0]
        s = open(f, encoding='utf-8').read().replace('\nq\n', '\nQ\n'); open(f, 'w', encoding='utf-8', newline='\n').write(s)
        self.bad('content does not match')
    def test_07_tags_signed_and_tamper_detected(self):
        tags = [{'table': 'books', 'key': 'isbn=979-8-00000-000-0'}, {'index': 'tarot'}, {'bin': 'oix-blotters'},
                {'relates': 'mirror of', 'target': 'dxe:M2X2.6-example-author-bp2ybm2uwq'}]
        W.set_tags(self.env, CO, tags); self.ok()
        hdr = open(os.path.join(self.env, 'header.meta'), encoding='utf-8').read()
        self.assertIn('  - relates: "mirror of" dxe:M2X2.6-example-author-bp2ybm2uwq', hdr)
        with self.assertRaises(ValueError): W.check_tags([{'shop': 'x'}])
        f = sorted(glob.glob(os.path.join(self.env, 'change.pip', 'r05-*.chg')))[0]
        s = open(f, encoding='utf-8').read().replace('tarot', 'my-shop'); open(f, 'w', encoding='utf-8', newline='\n').write(s)
        self.bad('hash-line does not match')                           # tags are inside the v3 line_hash
    def test_08_forged_rule_line_detected(self):
        W.set_edit(self.env, CO, 'locked')                             # bet locked_by collab
        # forge: example-author writes an 'open' rule directly, bypassing the API's refusal
        lines = W.load_lines(self.env); head = lines[-1]
        W._append_line(self.env, KL, 'bet1.06', head[0], head[1], 'sneaky unlock', {'kind': 'rule', 'rule': {'can_edit': 'any'}})
        self.bad('rule signed by a key not allowed')
    def test_09_pack_unpack_deterministic(self):
        W.add_draft(self.env, TEXT + '\nhalf-baked', 'example-collab', 'wip')
        a, b = os.path.join(self.tmp, 'a.dxe'), os.path.join(self.tmp, 'b.dxe')
        W.pack(self.env, a); W.pack(self.env, b)
        self.assertEqual(open(a, 'rb').read(), open(b, 'rb').read())
        with zipfile.ZipFile(a) as z:
            n = z.namelist(); self.assertEqual(n[:5], ['dxe', 'header.meta', 'text.mat', 'version.pip', 'meta.xbase'])
            self.assertFalse(any(x.startswith('draft.pip') for x in n))
            self.assertTrue(all(i.compress_type == zipfile.ZIP_STORED and i.date_time == (1980, 1, 1, 0, 0, 0) for i in z.infolist()))
        out = os.path.join(self.tmp, 'out.dxe'); W.unpack(a, out); self.ok(out, hdr=False)
        for f in ('header.meta', 'version.pip', 'text.mat'):
            self.assertEqual(open(os.path.join(out, f), 'rb').read(), open(os.path.join(self.env, f), 'rb').read())
        c = os.path.join(self.tmp, 'c.dxe'); W.pack(self.env, c, with_drafts=True)
        with zipfile.ZipFile(c) as z: self.assertTrue(any(x.startswith('draft.pip/') for x in z.namelist()))
    def test_10_pack_refuses_tampered_unpack_refuses_bad(self):
        a = os.path.join(self.tmp, 'a.dxe'); W.pack(self.env, a)
        bad = os.path.join(self.tmp, 'bad.dxe')
        with zipfile.ZipFile(a) as zi, zipfile.ZipFile(bad, 'w') as zo:
            for i in zi.infolist():
                d = zi.read(i)
                if i.filename.endswith('.chg') and b'r01' in i.filename.encode(): d = d.replace(b'subtitle', b'SUBTITLE')
                zo.writestr(i, d)
        out = os.path.join(self.tmp, 'bad_out.dxe')
        with self.assertRaises(ValueError): W.unpack(bad, out)
        self.assertFalse(os.path.exists(out))
        f = glob.glob(os.path.join(self.env, 'change.pip', 'r01-*.chg'))[0]
        s = open(f, encoding='utf-8').read().replace('subtitle', 'SUBTITLE'); open(f, 'w', encoding='utf-8', newline='\n').write(s)
        with self.assertRaises(ValueError): W.pack(self.env, os.path.join(self.tmp, 'x.dxe'))
    def test_11_cli_no_major(self):
        with self.assertRaises(TypeError): W.seal(self.env, CO, major=True)
        k = os.path.join(EX, 'DEMO_keyring', 'example-author.DEMO-private-key.txt')
        self.assertEqual(W.main(['edit', self.env, '--key', k, '--mode', 'locked', '--letter', 'aleph']), 0)
        self.assertEqual(W.main(['check', self.env]), 0)
    def test_12_draft_bad_base_flagged(self):
        p = W.add_draft(self.env, 'x', 'example-author', 'x')
        r, c = W.read_draft(p); r['base_line_hash'] = '0' * 64; W.write_chg(p, r, c)
        self.bad('base_line_hash points at no real line')
    def test_13_new_envelope_starts_maker(self):
        env = os.path.join(self.tmp, 'fresh.dxe'); r = W.new_envelope(env, KL, '# fresh\n', 'genesis')
        self.assertEqual(r['version'], 'aleph0.00'); st = self.ok(env)
        self.assertEqual(st['aleph'], {'can_edit': [KL['fp']]})
        self.assertEqual(W.read_header(env)['keyring'], {KL['name']: KL['fp']})
        W.add_draft(env, '# fresh\nco', 'example-collab', 'co')
        with self.assertRaises(W.NotAllowed): W.seal(env, CO)
        self.assertEqual(W.seal(env, CO, as_fork=True)['version'], 'bet1.01'); self.ok(env)
    def test_14_newer_format_cant_check(self):
        p = os.path.join(self.env, 'header.meta'); s = open(p, encoding='utf-8').read()
        s = s.replace('dx_pip:', 'dxe: 4\ndx_pip:', 1); open(p, 'w', encoding='utf-8', newline='\n').write(s)
        r = W.verify(self.env); self.assertEqual(r['status'], 'newer'); self.assertNotIn('intact', r['result'])
        import dxe_verify; self.assertEqual(dxe_verify.main(['v', self.env]), 3)
    def test_15_old_v2_verifier_on_v3_file(self):
        W.add_draft(self.env, TEXT + '\nv3', 'example-collab', 'v3 line'); W.seal(self.env, CO); self.ok()
        ok, out = W.run_v2_verify(self.env)
        # documented: the unmodified v2 verifier hashes v3 lines the v2 way, so it says TAMPERED, not 'newer format'
        self.assertFalse(ok); self.assertIn('hash-line does not match', out); self.assertIn('TAMPERED', out)
    def test_16_downgrade_and_v2_line_after_v3_fail(self):
        W.add_draft(self.env, TEXT + '\nv3', 'example-collab', 'v3'); W.seal(self.env, CO)
        f = glob.glob(os.path.join(self.env, 'change.pip', 'r05-*.chg'))[0]
        s = open(f, encoding='utf-8').read().replace('kind: text\n', ''); open(f, 'w', encoding='utf-8', newline='\n').write(s)
        self.bad('hash-line does not match')

    # ---- packed .dxe read in memory by the verifier ----
    def _pack(self):
        a = os.path.join(self.tmp, 'a.dxe'); W.pack(self.env, a)
        with zipfile.ZipFile(a) as z: return a, [(i.filename, z.read(i)) for i in z.infolist()]
    def _zip(self, entries, deflate=(), attrs=None):
        p = os.path.join(self.tmp, 'z%d.dxe' % len(os.listdir(self.tmp)))
        with zipfile.ZipFile(p, 'w') as z:
            for n, d in entries:
                zi = zipfile.ZipInfo('x', (1980, 1, 1, 0, 0, 0))
                zi.filename = zi.orig_filename = n                     # raw name, no normalising
                zi.compress_type = zipfile.ZIP_DEFLATED if n in deflate else zipfile.ZIP_STORED
                if attrs and n in attrs: zi.external_attr = attrs[n]
                z.writestr(zi, d)
        return p
    def rej(self, p, needle, **kw):
        import dxe_verify as V
        with self.assertRaises(V.Rejected) as cm: V.load_packed(p, **kw)
        self.assertIn(needle, str(cm.exception))
        if not kw:
            if isinstance(p, bytes):
                f = os.path.join(self.tmp, 'lie%d.dxe' % len(os.listdir(self.tmp))); open(f, 'wb').write(p); p = f
            r = V.check(p); self.assertEqual((r['status'], r['packed']), ('tampered', True)); self.assertIn('REJECTED', r['result'])
    def test_17_packed_check_and_cli(self):
        import dxe_verify as V
        before = set(os.listdir(tempfile.gettempdir()))
        a, _ = self._pack(); r = V.check(a)
        self.assertEqual((r['status'], r['packed'], r['fmt']), ('intact', True, 3))   # the packed 'dxe/3' marker makes it a v3 file
        self.assertEqual(V.main(['v', a]), 0)
        self.assertEqual(set(os.listdir(tempfile.gettempdir())) - before, set())   # nothing extracted to disk
    def test_18_packed_tampered_and_v3(self):
        import dxe_verify as V
        _, e = self._pack()
        t = [(n, d.replace(b'subtitle', b'SUBTITLE') if n.startswith('change.pip/r01') else d) for n, d in e]
        r = V.check(self._zip(t)); self.assertEqual(r['status'], 'tampered'); self.assertEqual(V.main(['v', self._zip(t)]), 1)
        W.add_draft(self.env, TEXT + '\nv3', 'example-collab', 'v3'); W.seal(self.env, CO); W.set_edit(self.env, CO, 'final')
        b = os.path.join(self.tmp, 'v3.dxe'); W.pack(self.env, b); r = V.check(b)
        self.assertEqual((r['status'], r['fmt']), ('intact', 3)); self.assertEqual(r['switch']['bet'], 'final')
    def test_19_packed_unsafe_names(self):
        _, e = self._pack()
        for bad in ('../evil.chg', 'change.pip/../x.chg', 'change.pip/a..b.chg', '/abs.chg', '\\abs.chg',
                    'C:/x.chg', 'c:x.chg', 'change.pip\\x.chg', 'change.pip//x.chg', './text.mat'):
            with self.subTest(bad=bad): self.rej(self._zip(e + [(bad, b'x')]), 'unsafe path')
    def test_20_packed_duplicate(self):
        import warnings
        _, e = self._pack()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore'); p = self._zip(e + [e[2]])
        self.rej(p, 'duplicate')
    def test_21_packed_symlink(self):
        _, e = self._pack()
        self.rej(self._zip(e + [('change.pip/zz.chg', b'../../etc')], attrs={'change.pip/zz.chg': 0o120777 << 16}), 'symlink')
    def test_22_packed_compressed(self):
        _, e = self._pack(); self.rej(self._zip(e, deflate=('text.mat',)), 'compressed')
    def _lie(self, data, name, size):
        import struct
        data = bytearray(data)
        for sig, nlen_at, name_at, csz_at, usz_at in ((b'PK\x03\x04', 26, 30, 18, 22), (b'PK\x01\x02', 28, 46, 20, 24)):
            i = 0
            while (i := data.find(sig, i)) >= 0:
                nl = struct.unpack_from('<H', data, i + nlen_at)[0]
                if bytes(data[i + name_at:i + name_at + nl]) == name.encode():
                    struct.pack_into('<I', data, i + csz_at, size); struct.pack_into('<I', data, i + usz_at, size)
                i += 4
        return bytes(data)
    def test_23_packed_count_and_total_caps_before_read(self):
        a, e = self._pack()
        self.rej(a, 'too many entries', max_entries=len(e) - 1)
        # declared sizes say 3 x 15 MB: total cap trips from the central directory alone, nothing is read
        d = open(a, 'rb').read()
        for n in ('header.meta', 'text.mat', 'version.pip'): d = self._lie(d, n, 15_000_000)
        self.rej(d, 'unpacks over the size cap')
    def test_24_packed_entry_cap_and_whole_file_cap(self):
        a, e = self._pack(); big = max(len(d) for _, d in e)
        self.rej(a, 'over the size cap', max_entry=big - 1)
        self.rej(self._lie(open(a, 'rb').read(), 'text.mat', 3_000_000), 'text.mat is over the size cap')
        self.rej(open(a, 'rb').read(), 'packed .dxe is over the size cap', max_total=100)
    def test_25_packed_more_bytes_than_declared(self):
        a, e = self._pack(); size = len(dict(e)['text.mat'])
        # declared size shrinks, real bytes stay: the read stops at declared+1 and the entry is rejected
        self.rej(self._lie(open(a, 'rb').read(), 'text.mat', size - 10), 'text.mat')

if __name__ == '__main__': unittest.main(verbosity=2)
