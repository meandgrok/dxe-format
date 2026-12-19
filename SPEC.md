# DXE Specification

Technical specification for the DXE Data Exchange Envelope (Seal v1). This is Section 5, *Technical Breakdown* (accurate as of 11/17/2026), of the DXE white paper, kept here as its own document. The white paper itself is in [WHITEPAPER.md](WHITEPAPER.md).

## 5. Technical Breakdown (Accurate as of 11/17/2026)

### Entries

An entry is the smallest unit of production. The entry itself is one UTF-8 text file with no BOM and LF line endings. A CR or a BOM makes it malformed. The *content* it carries can be any file; §7 explains how binary files are stored in, or next to, that text file.

An entry has three parts:

1. a **header** of signed fields, one `name: value` per line;
2. the **stored body**, between a `<---` line and a `---@` line;
3. a **tail** with the derived `entry_hash`, a readable `dx_name`, and one `sig:` line per signature.

**Signed fields.** The header fields are always taken in the order below. The entry's own `dxs` value picks the layout: `dxs: 1` uses the first eleven fields (text only), and `dxs: 2` uses all sixteen. New entries are written as `dxs: 2`.

| field | layout | value |
|---|---|---|
| `dxs` | 1, 2 | entry layout: `1` or `2` |
| `seq` | 1, 2 | 0, 1, 2 … with no gaps and no leading zeros |
| `addr` | 1, 2 | the readable pip address (§3). Optional |
| `prev` | 1, 2 | `GENESIS` for entry 0, otherwise the previous entry's `entry_hash` |
| `kind` | 1, 2 | `genesis`, `text`, `policy`, or `media` (dxs 2 only) |
| `tps` | 1, 2 | Unix seconds, self-reported |
| `note` | 1, 2 | one line of free text |
| `policy` | 1, 2 | genesis and policy entries only (§5) |
| `recipients` | 1, 2 | veiled bodies only (§6) |
| `body_enc` | 1, 2 | `plain` or `x25519-chacha20poly1305` |
| `body_sha256` | 1, 2 | SHA-256 of the stored body bytes |
| `media_type` | 2 | MIME type, such as `image/png`. Empty means text (§7) |
| `body_encoding` | 2 | `raw`, `base64` or `detached` (§7) |
| `body_size` | 2 | byte length of the original file (§7) |
| `content_sha256` | 2 | SHA-256 of the original file (§7) |
| `blob` | 2 | detached entries only: the blob's file name (§7) |

A value may not contain CR or LF, and may not start or end with a space or tab.

**Canonical bytes.** The *canonical bytes* C are the exact bytes that are hashed and signed. They start with a magic line that names the layout, followed by one `name=value` line per field, in the order above:

```
dxs 1:  C = UTF-8( "dxe-seal/1" LF  ||  dxs … body_sha256 (11 fields): name "=" value LF )
dxs 2:  C = UTF-8( "dxe-seal/2" LF  ||  dxs … blob (all 16 fields):    name "=" value LF )
```

An absent field still contributes `name=` with an empty value. A dxs 1 C is therefore always 12 lines, and a dxs 2 C is always 17. The entry's identity is

```
entry_hash = lowercase_hex( SHA-256(C) )
```

**Body commitment.** `body_sha256` is the SHA-256 of the body bytes as stored. For a veiled body, that means the ciphertext text, not the plaintext. The signatures therefore cover exactly what is on disk, and anyone can check an entry without being able to read it. Dxs 2 entries add a second hash, `content_sha256`, over the original file (§7).

**Signatures.** Each signature is Ed25519 over the role followed by C:

```
M(role) = UTF-8( magic " sig" LF "role=" role LF ) || C        role ∈ {author, generator}
sig     = Ed25519_sign(key, M(role))        stored as lowercase base32, no padding
```

`magic` is `dxe-seal/1` or `dxe-seal/2`, matching the first line of C.

A signature line reads `sig: <role> <name> ed25519:<base32 public key> <signature>`. The name is only a label. The public key (its *fingerprint*) is what counts. Because the role is inside the signed message, relabelling an author signature as a generator signature makes it invalid. One key may sign in both roles, and the same key may hold different roles in different envelopes. An entry may carry any number of signatures, but it needs at least one, and the same (role, key) pair may not appear twice.

**Closed header.** The verifier refuses any header field that is not a signed field of the entry's layout, and refuses duplicate fields. A dxs 1 entry that carries any of the five media fields is refused. Nothing unsigned can be added to the header and pass as part of it. `entry_hash` and `dx_name` in the tail are recomputed, not trusted.

**Kinds in v1.** Entry 0, and only entry 0, has kind `genesis`. Later entries are `text` (content), `policy` (a rule change, §5), or, in dxs 2 only, `media` (a file that is not plain text, §7). Entries are never edited in place. A revision is a new entry. The richer kinds of §9 are planned and not built.

### Lineage

Each entry commits to its predecessor through `prev`, which holds the previous entry's `entry_hash`. Since `entry_hash` covers every signed field, including `prev` and `body_sha256`, changing any byte of an entry changes its hash. If the change is made without the keys, the entry's own hash and signatures fail. If a key holder rewrites and re-signs the entry, that entry verifies on its own, but the next entry's `prev` no longer matches, and the chain breaks there. Rewriting history therefore means re-signing every later entry, under the policy in force at each one.

In Seal v1 the chain is a single line: entries are ordered by `seq`, which must run 0, 1, 2 … with no gaps or repeats, and `prev` links each entry to the one before it. There are no branches or merges in v1.

**Addressing.** In the code, the pip address is `aleph0.` followed by `seq` in two or more digits: `aleph0.00`, `aleph0.01`, … `aleph0.22`, `aleph0.123`. The letter is fixed to `aleph` in v1, because the code reserves the letter for lines and forks are not built. `addr` is optional in the file format, but the writer always sets it. When it is present, the verifier recomputes it from `seq` and rejects the entry if the two differ, even if every signature on it is valid. The address is for people. Order comes only from `seq` and the hash links.

*Planned, not built:* a rolling address in which the letter is aleph…tav from n mod 22 and the cycle is n div 22 (aleph0 … tav0, then aleph1 …). This scheme is not what v1 does, and it is not yet settled how it combines with using the letter for lines (below).

**Forks** *(planned, not built).* A label only means something inside one line. Two copies of the same genesis entry could each grow a valid second entry. Identity comes from the hash, and a reader can tag lines by their first signer (e.g. `bet0·ana`).

### Participants

A participant is anyone holding a signing key. An *author* is responsible for an entry's intent. A *generator* is the mechanism that encoded it: an application, a model, a script, or a device. The role belongs to the signature, not to the key. Each signature covers the role plus the canonical bytes, so it can't be moved to a different role. An entry may carry any number of signatures, and a verifier reports exactly which ones are present and valid, inferring nothing beyond them.

### Mutability

The genesis entry declares a signing policy: which keys may append and which signatures an entry needs. An entry that doesn't satisfy the policy is invalid. The policy can only be changed by an entry that satisfies the policy currently in force, so every rule change is itself on the chain. An envelope is *closed* when no further entry could satisfy the policy.
**Lock modes** (genesis field `lock`, the "diskette lock"): `free-fork` (anyone may continue or derive), `fork-with-key` (only listed keys may continue or derive), `read-only` (closed: no valid entries after genesis), `read-only-with-key` (closed, and the body is veiled to listed recipients). Outside veiled modes, a lock controls *validity, not copying*: a copy can be altered, but it will never verify as the original.

### Veiling

*Terminology: in this paper* seal *means signing,* lock *means the write-protect policy, and* veil *means encryption. "Veil" is a working word and is not yet confirmed. The v1 code and `SEAL-v1.md` still say "sealed body" for a veiled body (`seal_body`, `open_body`), "sealed shut" for a closed policy, and "sealed" for a veiled media entry. The command-line verb `seal` (as in `dxe_seal.py seal --file …`) creates a signed envelope; it does not veil anything unless `--to` is given.*

A body may be veiled to one or more X25519 recipient keys. The header stays readable: `seq`, `addr`, `prev`, `kind`, `tps`, `note`, `recipients` and the signatures are all plaintext, so an envelope can be routed, listed and fully verified without being opened. `recipients` is a signed, sorted, deduplicated comma list of `x25519:<base32 public key>`, and `body_enc` is `x25519-chacha20poly1305`.

The stored body of a veiled entry is

```
EOS1 x25519-chacha20poly1305
to: x25519:<recipient b32> <ephemeral public b32> <wrapped content key b32>     one line per recipient
nonce: <12-byte b32>
ct: <base64 of ChaCha20-Poly1305(cek, nonce, plaintext, aad = BODY_AAD)>
```

1. A fresh random 32-byte content key `cek` and a random 12-byte nonce are drawn for each entry.
2. For each recipient, a fresh ephemeral X25519 key `eph` is generated and
   - `shared = X25519(eph, recipient_pub)`
   - `wrap_key = HKDF-SHA256(ikm = shared, salt = eph_pub || recipient_pub, info = "dxe-seal/1 wrap")`
   - `wrapped = ChaCha20-Poly1305(wrap_key, nonce = 12 zero bytes, cek, aad = "dxe-seal/1 wrap" LF recipient_fp LF || eph_pub)`.
   The zero nonce is safe because every wrap key comes from a new ephemeral key.
3. `BODY_AAD = "dxe-seal/1 body" LF` followed by `name=value LF` for `seq, addr, prev, kind, tps, note, recipients`. The ciphertext is bound to its place in the chain and can't be moved into another entry.

`body_sha256` is computed over this stored text, so signing and veiling are independent: the signatures prove who made the ciphertext, and the recipient keys decide who can read it. The verifier checks that a veiled body is well formed and that its `to:` list equals the signed `recipients`. Opening fails with `NotAllowed` when the key is not on the `to:` list, or when authentication fails, for instance when someone claims a listed public key without holding its secret.

Limits in v1: the ciphertext reveals the plaintext length; the header, including `note`, is not veiled; and the X25519, ChaCha20-Poly1305 and HKDF code is pure Python. It is checked against the RFC 7748 and RFC 8439 test vectors but is not constant-time, so v1 is for DEMO keys only until a vetted library replaces it.

### Media and content types

An entry's body may hold any kind of file: a PNG, an MP4, a markdown page, or a format no reader on hand can display. Five signed fields, added in layout `dxs: 2`, say what the file is, how to read it back, and how to check it:

| field | meaning |
|---|---|
| `media_type` | the standard MIME type, in lowercase, such as `image/png`, `video/mp4` or `text/markdown`. If it is empty, the body is text |
| `body_encoding` | how to turn the body back into the file: `raw` (the file is UTF-8 text with LF line endings), `base64` (a binary file stored inline), or `detached` (the file is kept outside the entry) |
| `body_size` | the size of the original file, in bytes |
| `content_sha256` | the SHA-256 of the original file |
| `blob` | detached entries only: the file's name in the envelope's `blobs\` folder |

These fields are inside the canonical bytes, so nobody can relabel a PNG as a video, or swap the file, without breaking the entry.

**Base64 form.** A `base64` body is written in lines of 76 characters joined with LF. Only that one form is accepted, so each file has exactly one stored body.

**Two hashes.** There are two hashes because they serve two different readers:

- `body_sha256` covers the bytes as stored, so anyone can verify the envelope, even a veiled one.
- `content_sha256` covers the original file, so the actual image or video in your hand can be matched to the record.

For an open body, the verifier checks both. For a veiled body, it can check only `body_sha256`. The recipient checks `content_sha256` after opening the veil.

**Three ways to carry a file.**

| mode | stored body | who can check the file |
|---|---|---|
| open | the file itself (`raw`) or its base64 (`base64`) | anyone |
| veiled | the veil's ciphertext of the file's bytes; `body_encoding` is still `raw` or `base64` | only a recipient, after opening the veil |
| detached | empty; `body_encoding: detached` and `blob: <name>` | anyone who has the blob |

**Detached blobs.** A large file, such as a video, can be kept next to the entry instead of inside it. The entry carries no body, only the blob's name, `media_type`, `body_size` and `content_sha256`. The file sits in the envelope's `blobs\` folder, byte for byte, so the entry files stay small. A blob name is a plain file name: letters, digits, `.`, `_` and `-`, with no folders.

**Reader rules.**

- A swapped or changed blob fails verification, and so does the chain.
- A missing blob is reported as missing, while the chain and its signatures still verify. The result stays `intact`, with the note `detached blob <name> is missing - signatures and chain checked, content not checked`.
- A type the reader can't display still verifies, with the note `valid, can't show this format (<type>) - hashes and signatures checked`. The reference reader can show text, the common image, video and audio types, and PDF.

Provenance never depends on being able to render the file.

**Compatibility.** The media fields arrived in layout `dxs: 2`, whose canonical bytes start with `dxe-seal/2`. Adding them to the `dxe-seal/1` bytes, even as empty lines, would have changed the signed bytes of every existing entry and broken their signatures. So:

- `dxs: 1` entries keep their exact original bytes and still verify untouched;
- a chain may mix both layouts;
- a `dxs: 1` entry carrying media fields is refused;
- since `dxs` is itself signed, an entry can't be moved from one layout to the other without breaking its signatures.

**Command line.** `dxe_seal.py seal` and `append` take `--file` to add a file, `--detached` to keep it in `blobs\`, and `--type` to override the media type guessed from the extension. An unknown extension becomes `application/octet-stream`. `extract` writes the original file back out after checking `body_size` and `content_sha256`; a veiled entry needs the recipient's `--key`. In the code, the verb `seal` means "create the envelope", not "veil".

**Current limits.** Detached blobs can't be veiled yet.

### Verification

The verifier needs only the envelope and nothing secret. It loads every entry file, sorts by `seq`, requires `seq` to run 0, 1, 2 … without gaps or repeats, and replays the chain from genesis. For each entry, in order:

1. Parse. Reject a BOM, a CR, a missing `<---` or `---@`, an unknown or duplicate header field, a missing required field, or an unexpected tail line.
2. `dxs` is `1` or `2`, and `addr` (if present) equals the address computed from `seq`.
3. Recompute C (for the entry's layout) and `entry_hash`, and compare with the stored `entry_hash`.
4. Recompute SHA-256 of the stored body, and compare with `body_sha256`.
5. `prev` equals the hash of the previous entry (`GENESIS` for entry 0).
6. Kind rules: `genesis` at entry 0 and nowhere else; `genesis` and `policy` entries carry a valid canonical policy; no other kind carries one.
7. Body rules: a `plain` body lists no recipients; a veiled body has a sorted list of valid recipients, and its `to:` lines match it exactly.
8. Media rules (dxs 2): the media fields are well formed. Whenever this reader can see the content (an open body, or a blob that is present), it matches `body_size` and `content_sha256`.
9. Verify every signature on its own, over M(role). Any invalid signature, unknown role, malformed key or duplicate (role, key) breaks the entry, as does having no signatures.
10. Select the governing policy: the entry's own policy at genesis, otherwise the policy in force. If that policy is closed, the entry is invalid. Otherwise the entry must meet it. A valid signature from a key outside the role's set is reported as `valid, counted: no` and does not break the entry.
11. If the entry is a `policy` entry, its policy governs from the next entry on.

Replay stops at the first failure, because nothing after it can be trusted. The result is `intact` or `tampered`, with the policy state (`open` or `closed`) and the status of each signature. `header.meta` is an unsigned summary. If it disagrees with the chain, the verifier only notes "header out of date", because the chain is authoritative. A missing blob and a format this reader can't show also only add notes (§7). The writer applies the same policy rules before it appends, but the verifier never relies on that.

*Planned, not built:* step 12, check each anchor attachment (§10) against the entry hash, outside the signed bytes.

**Tested cases.** The Seal test suite (23 tests, all passing on DEMO keys) covers:

| case | result |
|---|---|
| edit a signed field (`note`) in an earlier entry | `entry_hash does not match` at that entry |
| a key holder rewrites and re-signs an earlier entry | that entry verifies; the next one fails `prev does not match` |
| missing generator, author not in the set, roles swapped | writer refuses (`NotAllowed`) |
| an entry forced past the writer without the needed signatures | verifier: `does not meet the signing policy` |
| relabel an author signature as generator, or both ways | `signature … is INVALID` |
| close, then append or try to re-open the policy | writer raises `Closed`; a forced entry fails `envelope is closed` |
| policy takeover signed by a key outside the policy in force | rejected; the old policy stays in force |
| validly signed entry with the wrong pip address | `address aleph0.07 does not match entry 1` |
| unsigned extra header field (`owner:`) | `unknown header field owner` |
| wrong recipient, or a recipient claiming another's public key | `NotAllowed`; the body stays veiled |
| genesis with a closed policy, or not meeting its own policy, or relabelled `text` | refused |
| a v3 verifier reading a v1 envelope | `newer`, not intact or tampered |
| a PNG round trip, open and veiled | the same file comes back; a veiled one only with the recipient's key |
| relabel a signed `media_type` | the entry fails |
| swap a detached blob | the entry and the chain fail |
| delete a detached blob | `intact`, with a "blob is missing" note; signatures and chain still checked |
| a type the reader can't show | `intact`, with the "valid, can't show this format" note |
| old `dxs: 1` entries, and a `dxs: 1` entry smuggling media fields | old entries verify untouched; the smuggled fields are refused |
| `--file` in, `extract` out, on the command line | the original file comes back byte for byte |

The tests also pin the exact canonical bytes and check the X25519 and ChaCha20-Poly1305 code against RFC 7748 §6.1 and RFC 8439 §2.8.2.

**Worked example (DEMO keys).** This example uses the original `dxs: 1` text layout, which still verifies unchanged. The policy is one author from {example-author} and one generator from {mira.ide}. The keys are DEMO keys derived in memory by the test suite. Only public values are shown here, and signatures are truncated.

```
example-author (author)     ed25519:emn6jmrqchvxftdokntnapzl4tutzkia7xi2g3c6hhafzzyrqz7q
mira.ide       (generator)  ed25519:tnlsnvl4xegg2lvqquvzcvefzyydrral5beaj6yewjoc6njph6kq
example-author (recipient)  x25519:ee3lirewkahy5qukuf3dbh22mxxfjlnsbhkxqigemiya3d745mha
```

Genesis entry `entry.pip/e00-w33rs.ent` (tps fixed at 1793318400):

```
dxs: 1
seq: 0
addr: aleph0.00
prev: GENESIS
kind: genesis
tps: 1793318400
note: genesis
policy: authors=ed25519:emn6jmrq…zzyrqz7q;need_author=1;generators=ed25519:tnlsnvl4…h6kq;need_generator=1
body_enc: plain
body_sha256: ee8b5fc585f78f99afa4fc9c09f69931b0ff96abadb1d860621b8dd726ad3078
<---
Genesis: DEMO envelope for Seal v1.
---@
entry_hash: b6f7191e44a40dd679980b296610ec381b5665d9d67785a0d6f88ab3717c2b38
dx_name: M2X2.6-example-author-w33rshseuq.dusk-sea-ink-door-jar
sig: author example-author ed25519:emn6jmrqchvxftdokntnapzl4tutzkia7xi2g3c6hhafzzyrqz7q qoa2pxvkufkk3uno…
sig: generator mira.ide ed25519:tnlsnvl4xegg2lvqquvzcvefzyydrral5beaj6yewjoc6njph6kq 4wuohtxkqpu5pvy6…
```

(The policy line is shortened here; in the file it holds both full fingerprints.) Its canonical bytes are 12 lines, with `recipients=` empty:

```
dxe-seal/1
dxs=1
seq=0
addr=aleph0.00
prev=GENESIS
kind=genesis
tps=1793318400
note=genesis
policy=authors=ed25519:emn6jmrq…;need_author=1;generators=ed25519:tnlsnvl4…;need_generator=1
recipients=
body_enc=plain
body_sha256=ee8b5fc585f78f99afa4fc9c09f69931b0ff96abadb1d860621b8dd726ad3078
```

SHA-256 of these bytes (with full fingerprints) is `b6f7191e…717c2b38`, the stored `entry_hash`. Ed25519 is deterministic, so the same keys, body and tps reproduce this entry exactly.

A second entry veiled to example-author has a readable header (`seq: 1`, `addr: aleph0.01`, `prev: b6f7191e…717c2b38`, `note: veiled to example-author`, `recipients: x25519:ee3lirew…`, `body_enc: x25519-chacha20poly1305`) and a body of one `to:` line, a `nonce:` and a `ct:`. Its `body_sha256` and `entry_hash` change on every run, because the content key, the nonce and the ephemeral key are fresh. The verifier, holding no secrets, reports:

```
.dxe seal verify  (cryptography)  demo.dxe
  OK #0   aleph0.00  genesis  author:example-author=valid, generator:mira.ide=valid  [text: checked (dxs 1 text)]
  OK #1   aleph0.01  text     author:example-author=valid, generator:mira.ide=valid  [text: sealed (only a recipient can check content_sha256)]
  policy: open
RESULT: chain intact - every entry linked, signed and within policy.
```

### Entry kinds

- `checkpoint`: hand work, committed on a session close, hard save, or interval, carrying a hash of the edit history so far.
- `generation`: one model iteration, carrying a hash of the prompt, the model and version, the seed, and its parent output.
- `selection`: author-signed, pointing at the generation entries that were picked, approved, or rejected.
- `import`: genesis for a pre-existing work (see §11).

A single chain can mix all four. The format doesn't rank one process over another. It records each one accurately.

### Time, identity, and the Record

A signature shows that a key signed something, but not who held the key or when. **Anchors** are unsigned attachments that record a commitment of the entry hash to an outside witness: an RFC 3161 timestamp authority, a transparency log, or OpenTimestamps. Anchors live outside the canonical bytes, so they can be added later without breaking the chain.
**The Record** is a public, append-only Merkle log modeled on Certificate Transparency. Each new aleph0 registers its genesis hash, the owner's key fingerprint, its lock mode, and the time it was logged. It never stores content. Its signed receipts serve as anchors. Limits: an operator has to be trusted unless the log roots are published or mirrored. Registering first proves the earliest claim, not who actually made the work. Even a hash reveals that something exists, so registration is optional.
**Identity** comes from key fingerprints published somewhere the owner controls, or registered with a third party.

### Prior works

A work made before DXE gets an `import` genesis. Provenance starts at the moment of import. Earlier history rests only on the attached exhibits (dated files, commits, emails, archive captures, the app's own project history), and each exhibit is only as strong as it is on its own.

### Integration

For software makers, there are three things to do: hold a generator key (ideally one per install), commit entries at checkpoints and exports, and offer back-registration that attaches the history the app already keeps. A small reference `dxe-sdk` (commit, sign, export, import) lowers the cost of adopting it.

### Evidentiary use

DXE produces tamper-evident technical evidence. Whether it's admissible, and how much weight it carries, depends on jurisdiction and on how keys were handled, which is a legal question outside this spec.

### Related work

C2PA / Content Credentials, signed git commits, Certificate Transparency, OpenTimestamps. How DXE differs: it's an append-only lineage rather than a signature on the final file, signatures are role-separated by author and generator, it has built-in veiling and lock policy, and it's small enough to run anywhere.

---

**Status (Nov 1, 2026):** Seal v1 (entries, chain, roles, policy, closing, veiling, addressing, and any-media entries in `dxs: 2` with detached blobs) is built and tested on DEMO keys. Detached blobs can't be veiled yet. Still planned: forks/merge, the `lock` field, anchors, the entry kinds, the Record, and the SDK.

The Seal v1 reference implementation is in [`seal/`](seal/), with its own implementation notes in [`seal/SEAL-v1.md`](seal/SEAL-v1.md).
