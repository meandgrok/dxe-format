![DXE FORMAT](header.png)

# DXE Data Exchange Envelope

**Draft spec & working Seal v1 prototype — runs.** DXE is a provenance-aware, secure universal content envelope for shared and remixed content distributed through digital distribution channels.

A DXE format project by Dani and Grok · ALICE_BOX, shared as part of [me & grok](https://github.com/meandgrok).

## What DXE is

DXE (Data Exchange Envelope) is a dual-signed, provenance-aware content envelope. It carries a piece of work together with its whole history: who wrote each version, which tool helped make it, who forked it, and whether anything was changed afterward.

- Every entry commits to the hash of the entry before it, so the history is an append-only chain.
- Every entry is signed twice: once by the **author** (who is responsible for the content) and once by the **generator** (the tool, model, script, or device that encoded it).
- Change one old entry and the chain breaks, and every later version is flagged.
- An optional **veil** encrypts entry bodies to recipient keys while the header stays readable, so an envelope can be routed and verified without being opened.
- Entries can carry any kind of file (text, images, video, or formats no reader can show), inline or as a detached blob.

## Documents

- [WHITEPAPER.md](WHITEPAPER.md) — the white paper: The Short Version, the Abstract, and Sections 1–4 (Purpose and Reasoning, Format, Intentions of Usage, Genesis and Tracked Production). The Conclusion is still to be written.
- [SPEC.md](SPEC.md) — the technical specification: Section 5, Technical Breakdown (entries, lineage, participants, mutability, veiling, media, verification, entry kinds, the Record, and related work).
- [seal/SEAL-v1.md](seal/SEAL-v1.md) — implementation notes for the Seal v1 reference code.

## Seal v1

`seal/` holds the Seal v1 reference implementation, written in Python and using only the standard library (it uses the `cryptography` package for Ed25519 when that is installed, and falls back to a pure-Python implementation otherwise). Python 3.9 or newer.

| file | what it is |
|---|---|
| `seal/dxe_seal.py` | Seal v1 writer, verifier, and command line (`verify`, `seal`, `append`, `extract`) |
| `seal/crypt_pure.py` | X25519, ChaCha20-Poly1305, and HKDF-SHA256 for veiling |
| `seal/dxe_common.py`, `seal/ed25519_pure.py` | shared hashing, naming, and Ed25519 helpers |
| `seal/dxe_write.py`, `seal/dxe_verify.py` | the earlier v2/v3 envelope writer and verifier, kept because the test suite covers them |
| `seal/vendor/` | the original v2 verifier, kept only so a test can show what it says about a v3 file |
| `seal/tests/` | the test suite (49 tests) and a rebuilt v2 example fixture with DEMO keys |

### Quick start

Run the tests from the repository root:

```
python -m pytest -q seal/tests
```

or with the standard library only:

```
cd seal
python -m unittest tests.test_dxe_seal tests.test_dxe_write
```

Make two DEMO key files (publicly known test keys, never for real work):

```
cd seal
python -c "import hashlib; from dxe_common import ed_pub, key_fp
for n in ('example-author', 'example-tool'):
    s = hashlib.sha256(b'DXE DEMO KEY - not for real use - ed25519 - ' + n.encode()).digest()
    open(n + '.DEMO-private-key.txt', 'w').write('# DEMO KEY - PUBLICLY KNOWN - NEVER USE FOR REAL WORK\nmaker: %s\nseed_hex: %s\npublic: %s\n' % (n, s.hex(), key_fp(ed_pub(s))))"
```

Create, extend, check, and extract from an envelope:

```
python dxe_seal.py seal demo.dxe --text "Hello from a demo envelope." --author example-author.DEMO-private-key.txt --generator example-tool.DEMO-private-key.txt --note genesis
python dxe_seal.py append demo.dxe --file picture.png --author example-author.DEMO-private-key.txt --generator example-tool.DEMO-private-key.txt --note "add a file"
python dxe_seal.py verify demo.dxe
python dxe_seal.py extract demo.dxe 1 picture-out.png
```

Check the bundled v2 example with the v3 verifier:

```
python dxe_verify.py tests/fixtures/example_document.dxe
```

## Status and limits

- **Seal v1 is a prototype that runs on DEMO keys only.** The pure-Python X25519, ChaCha20-Poly1305, and HKDF code is checked against the RFC test vectors but is not constant-time, so it must not be used with real keys until a vetted library replaces it.
- The white paper is a **draft**. Its Conclusion is still marked WIP, and Section 3e (Collaborative Redistribution and Remixing) and Section 4 (Genesis and Tracked Production) are still marked "Coming soon."
- Not built yet: forks and merges, the `lock` field, anchors, the planned entry kinds, the Record, and an SDK. Detached blobs can't be veiled yet.
