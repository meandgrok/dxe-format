# DXE Seal v1 (`dxe: 4`, `seal: 1`)

Seal v1 adds four things to a .dxe envelope: append-only entries that each carry author and generator signatures, a signing policy that lives inside the chain, a closed (sealed-shut) state, and bodies encrypted to recipient keys while the entry header stays readable. Signing and sealing are separate. A signature covers the stored body bytes, so you can check an envelope without being able to read it.

Code: `dxe_seal.py` (writer and verifier) and `crypt_pure.py` (X25519, ChaCha20-Poly1305 and HKDF-SHA256, stdlib only). Tests: `python tests/test_dxe_seal.py`. The v2 and v3 files (`dxe_common.py`, `dxe_verify.py`, `dxe_write.py`) are unchanged. On a Seal v1 envelope, the v3 verifier answers `newer` (exit 3), not intact or tampered.

Since 2026-11-01 an entry can carry any kind of file, not just UTF-8 text: a PNG, an MP4, or a format nobody has a viewer for. Those entries use entry layout `dxs: 2` (see **Media** below). Entries written before then are `dxs: 1` and verify exactly as they always did.

Not in v1: forks or branches (every entry is on `aleph`), packed form, device subkeys. Those are open questions.

## Layout

```
name.dxe\
  header.meta            readable summary, NOT signed (the chain is the truth)
  entry.pip\e00-xxxxx.ent
  entry.pip\e01-xxxxx.ent ...
  blobs\<name>           detached files (dxs 2, optional), stored byte for byte
```

All files are UTF-8 with no BOM and LF line endings. A CR or a BOM in an entry makes it malformed.

## Entry file

```
<field>: <value>        one line per signed field that has a value, any order
<---
<stored body>           plaintext, or the EOS1 sealed text below
---@
entry_hash: <sha256 hex of the canonical bytes>
dx_name: M2X2.6-<first signer>-<short id>.<five words>
sig: <role> <name> ed25519:<b32 public key> <b32 signature>
sig: ...                as many as you like, in either role
```

The body runs from the first `\n<---\n` to the last `\n---@\n`. The verifier refuses any header field that is not in the signed list, and refuses duplicates, so nothing unsigned can pose as part of the header. `entry_hash` and `dx_name` are derived values that the verifier recomputes. A `sig` name is only a label; the fingerprint is what counts.

## Signed fields (this order)

| field | value |
|---|---|
| `dxs` | `1` (text-only layout, 11 fields) or `2` (media layout, all 16 fields). New entries are written as `2` |
| `seq` | 0, 1, 2 ... with no gaps and no leading zeros |
| `addr` | the readable pip address, `aleph0.<seq, two digits or more>`. Optional. If present, the verifier recomputes it from `seq` and rejects the entry when they differ |
| `prev` | `GENESIS` for entry 0, otherwise the previous entry's `entry_hash` |
| `kind` | `genesis` (entry 0 and only entry 0), `text`, `policy`, or `media` (dxs 2 only: a file that is not plain text) |
| `tps` | Unix seconds |
| `note` | free text on one line |
| `policy` | genesis and policy entries only (see below) |
| `recipients` | comma list of `x25519:<b32>`, sorted and deduplicated, for sealed bodies only |
| `body_enc` | `plain` or `x25519-chacha20poly1305` |
| `body_sha256` | sha256 hex of the stored body bytes (UTF-8), so ciphertext when the body is sealed. Anyone can check it |
| `media_type` | dxs 2. The MIME name in lowercase, like `image/png`, `video/mp4` or `text/markdown`. Empty means text |
| `body_encoding` | dxs 2. `raw` (the content is UTF-8 text), `base64` (the content is a binary file), or `detached` (the content is a blob file, see below) |
| `body_size` | dxs 2. Byte length of the decoded content (the original file) |
| `content_sha256` | dxs 2. sha256 hex of the decoded content, the original file bytes. For a sealed body only a recipient can check it, after decrypting |
| `blob` | dxs 2, detached entries only. The file name of the blob in `blobs\` |

A value may not contain CR or LF and may not start or end with a space or tab.

## The canonical bytes (exact)

```
dxs 1:  C = UTF-8( "dxe-seal/1" LF   for dxs .. body_sha256 (the first 11 fields):  name "=" value LF )
dxs 2:  C = UTF-8( "dxe-seal/2" LF   for dxs .. blob (all 16 fields, in the order above):  name "=" value LF )
```

An absent field contributes `name=` LF with an empty value, so a dxs 1 C has exactly 12 lines and a dxs 2 C has exactly 17. `entry_hash = sha256(C)` in lowercase hex. A dxs 1 entry may not carry any of the five media fields; the verifier refuses them as unsigned.

Each signature signs its role together with C:

```
M(role) = UTF-8( magic " sig" LF "role=" role LF ) || C      magic is dxe-seal/1 or /2 to match C; role is author or generator
sig     = Ed25519(seed, M(role)),  stored as lowercase base32 with no padding
```

Moving a signature from one role to the other changes M, so it fails verification. One key can sign in both roles, and a key can play different roles in different envelopes.

## Policy

The canonical policy is one line, with its fields in this exact order:

```
authors=<set>;need_author=<n>;generators=<set>;need_generator=<n>
<set> = any | none | ed25519:<fp>,ed25519:<fp>,...   (sorted, deduplicated)
<n>   = 0..99, and need_author + need_generator must be at least 1
```

An entry meets a policy when, for each role, the number of distinct keys with a valid signature in that role and a fingerprint in that role's set (any key counts for `any`) is at least `need_<role>`. A valid signature from a key outside the set is reported as `valid, counted: no` and does not break the entry. Any invalid signature does break it.

- **Genesis**: entry 0 carries the first policy and must meet that policy.
- **Change**: a `kind: policy` entry must meet the policy currently in force. Its new policy governs every later entry, and the change itself is recorded in the chain.
- **Closed**: a policy is closed when no entry can meet it, that is when some role needs n > 0 keys and its set is `none` or holds fewer than n keys. `close()` writes `authors=none;need_author=1;generators=none;need_generator=1`. After that, every entry, including one that tries to change the policy back, is invalid by construction. A genesis entry can't be closed.

The writer refuses entries that break the policy (`NotAllowed`, or `Closed` when the envelope is closed). The verifier enforces the same rules on its own, so an entry forced past the writer still fails verification.

## Verify (replay)

Load every `.ent` file, sort the entries by `seq`, then check each entry in order. Stop at the first failure, because everything after it can't be trusted:

1. The format is valid and every field is known.
2. `addr` matches `seq`.
3. `entry_hash` matches the recomputed hash.
4. `body_sha256` matches the body.
5. `prev` links to the previous entry.
6. The kind and policy rules hold.
7. The sealed body is well formed and its `to:` list equals `recipients`.
8. For dxs 2: the media fields are well formed, and the decoded content matches `body_size` and `content_sha256` whenever this reader can see it (an open body, or a blob that is present).
9. Every signature is valid on its own.
10. The entry meets the governing policy, and that policy is not closed.

The result is `intact` or `tampered`, together with the policy state (`open` or `closed`) and the status of each signature. A `header.meta` that disagrees with the chain only adds the note "header out of date". A missing blob and a format this reader can't show also only add notes (see Media).

## Sealing (body only)

```
EOS1 x25519-chacha20poly1305
to: x25519:<recipient b32> <ephemeral public b32> <wrapped content key b32>      one line per recipient
nonce: <12-byte b32>
ct: <base64 of ChaCha20-Poly1305(cek, nonce, plaintext, aad=BODY_AAD)>
```

- The crypto labels (`dxe-seal/1 wrap`, `dxe-seal/1 body`) stay the same for dxs 1 and dxs 2 entries.
- `cek` is a fresh random 32-byte key for each entry.
- For each recipient, sealing makes a fresh ephemeral X25519 key and computes:
  - `shared = X25519(eph, recipient)`
  - `wrap_key = HKDF-SHA256(shared, salt = eph_pub || recipient_pub, info = "dxe-seal/1 wrap")`
  - `wrapped = ChaCha20-Poly1305(wrap_key, nonce = 12 zero bytes, cek, aad = "dxe-seal/1 wrap" LF recipient_fp LF || eph_pub)`
- The plaintext is the content bytes: UTF-8 text for `raw`, the file itself for `base64`. The `ct:` line is base64 either way.
- `BODY_AAD` is `"dxe-seal/1 body" LF` followed by `seq, addr, prev, kind, tps, note, recipients` written as `name=value LF`, so a sealed body can't be moved to another entry.
- Opening fails with `NotAllowed` when the key is not on the `to:` list or when authentication fails. The ciphertext shows the length of the plaintext.

Encryption hides and signing proves. The crypto is pure Python and checked against the RFC 7748 and RFC 8439 test vectors. It is not constant-time, so it is for DEMO keys until a vetted library is chosen.

## Media (dxs 2)

An entry can hold any file. Four signed fields say what it is and how to get it back, and because they are signed, nobody can relabel a PNG as a video, or swap the file, without breaking the entry.

- **`media_type`** is the standard MIME name. Empty means text, which is what every older entry is.
- **`body_encoding`** says how to turn the body back into the file:
  - `raw`: the body is the file, as UTF-8 text with LF line endings.
  - `base64`: the body is the file in base64, in lines of 76 characters joined with LF. Only that one form is accepted, so each file has exactly one stored body.
  - `detached`: there is no body (see below).
- **`body_size`** is the length of the original file in bytes.
- **`content_sha256`** is the sha256 of the original file.

There are two hashes on purpose. `body_sha256` covers what is stored in the entry, so anyone can check it, even when the body is sealed. `content_sha256` covers the original file, so the image or video in your hand can be matched to the entry. For an open body the verifier checks both. For a sealed body it can only check `body_sha256`, and the recipient checks `content_sha256` after decrypting (`read_content` does this and raises `ContentMismatch` if it does not match).

### Three ways to carry a file

| mode | body | who can check the file |
|---|---|---|
| open | the file itself (`raw`) or its base64 (`base64`) | anyone |
| sealed | EOS1 ciphertext of the file's bytes, `body_encoding` still `raw` or `base64` | only a recipient, after decrypting |
| detached | empty; `body_encoding: detached`, `blob: <name>` | anyone who has the blob |

**Detached blobs** are for big files such as video. The entry carries no body, only the blob's file name, `media_type`, `body_size` and `content_sha256`. The file itself sits in the envelope's `blobs\` folder under that name, byte for byte, so the entry files stay small. A blob name is a plain file name (letters, digits, `.`, `_`, `-`; no folders). Detached blobs are not sealed in this version.

- If the blob is present, the verifier checks its size and hash. A swapped or changed blob makes the entry, and the chain, fail.
- If the blob is missing, the verifier still checks everything else, including every signature and the chain. The result stays `intact`, with the note `detached blob <name> is missing - signatures and chain checked, content not checked`.

### Formats a reader can't show

Verifying never depends on being able to display a file. When the type is not one this reader knows how to hand to a viewer (text, the common image, video and audio types, PDF), a valid entry gets the note `valid, can't show this format (<type>) - hashes and signatures checked`.

### Why `dxe-seal/2` and not new empty fields under `/1`

Adding the fields to the `/1` bytes, even as empty lines, would change the signed bytes of every existing entry and break all of their signatures. So the entry's own signed `dxs` picks the layout: `dxs: 1` uses the original 11 fields under `dxe-seal/1`, byte for byte, and `dxs: 2` uses all 16 fields under `dxe-seal/2`. Old envelopes still verify untouched, a chain can mix the two, and since `dxs` is inside the signed bytes, an entry can't be moved from one layout to the other without breaking its signatures.

### Command line

```
python dxe_seal.py <name.dxe>                                    verify (same as: verify <name.dxe>)
python dxe_seal.py seal   <name.dxe> --file boxman.png --author k.txt --generator m.txt
python dxe_seal.py append <name.dxe> --file walk.mp4 --detached --author k.txt --generator m.txt
python dxe_seal.py append <name.dxe> --file x.bin --type application/x-boxman-rig --to x25519:<b32> ...
python dxe_seal.py append <name.dxe> --text "a line" ...
python dxe_seal.py extract <name.dxe> 3 out.png [--key recipient.txt]
```

- The media type is guessed from the file extension. `--type` overrides it, and an unknown extension becomes `application/octet-stream`.
- A text file that is UTF-8 with LF line endings is stored as readable text. Every other file is stored as base64.
- `extract` writes the original file back out after checking `body_size` and `content_sha256`. A sealed entry needs `--key`.
- Key files are DEMO keys. Signing keys use `maker:` and `seed_hex:`, and recipient keys use `maker:` and `x25519_secret_hex:`. The command line never prints either.
