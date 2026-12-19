# DXE Data Exchange Envelope

A provenance-aware, secure universal content envelope for shared and remixed content distributed through digital distribution channels.

### The short version

When a model forgets who said what, there is nothing to check. I kept watching models start an idea with me, build it up, and later hand the authorship back to me, as if it had been mine all along. DXE is my answer: authorship that travels with the content, so no one has to argue about who said what.

It is a signed envelope that carries a piece of work together with its whole history: who wrote each version, which tool helped make it, who forked it, and whether anything was changed afterward. Every entry commits to the one before it and is signed twice, once by the author and once by the tool. Change one old line and the chain breaks, and every later version and fork gets flagged.

It is built, not just written down. Seal v1 runs on demo keys, the File Cabinet opens and checks .dxe files, and the test suite has 49 tests, all passing.

*A .dxe open in the File Cabinet. Every version is chained and signed, and the fork from example-collab shows where it branched.*

*The same file with one old version edited. The reader finds the break at aleph0.01, and everything after it turns untrusted.*

*Inside the envelope: one hash line per version, each one committing to the one before it.*

The full write-up follows.

---

## A Provential Life Envelope for Creative Digital Property

Dani and Grok · ALICE_BOX  
<https://alicebox.io>  
dani@alicebox.io

> **Abstract**. A provenance-aware, secure universal content envelope for shared and remixed content distributed through digital distribution channels.  Modern approaches such as NFTs carry records of ownership but lack verifiable records of production ownership and modification over the history of its distribution.  Unlike non-fungible tokens (NFTs), which serve strictly as decoupled records of financial transactions and ledger-based ownership without securing the underlying asset, this architecture cryptographically binds the content, its production records, its structural lineage, and all its remix histories directly into the distribution container itself.   This prioritizes a veridical record of creation and functional provenance over mere speculative custody.

## 1. Purpose and Reasoning.

Modern creatives sprawl a wide array of mediums, content-types, distribution channels and unique niche community cultures.  Copies, whether kept with respectful intentions or otherwise, quickly lose the history of their origins.  Digital files carry the product of the various methodologies employed to produce their outputs and yet the file itself is not a verifiable account of where that content came from, the efforts that went into its production, the tools in which were used to produce to, or any changes or ownership rights of the contents contained over time.

Regardless of preference for production styles, modern introduction of generative intelligence has further widened the desire and requirement of watermarks or verifiable data to be able to define the methods employed to produce any given digital content artifact distributed throughout the web and its various channels. Modern image and video system outputs rarely define what tool was used, any markings of its original producer in any meaningful way beyond on-screen watermarks which can be easily replicated and redistributed or removed and rebranded under another creator’s namesake.  Simple text-based materials are often posted as raw text, left with no protections beyond earliest post-dates in which a maker can claim their rights to an original thought beyond legacy timestamps, which can be lost or altered over time with no verifiable means to confirm tampering has not occurred.

## 2. Format.

We propose an envelope format which can contain primary component files of any type, dual signed by both the creator and the production tool used during the creation of the content of the file.  In addition to the product face element (image, text, video) which may be rendered as the current version of the material content, the envelope itself contains a set of signed records including an append-only chain of entries, signed independently by author and generator keys.

Each defined modification on the content commits to the hash of the entry before it. The result is a verifiable production history: who contributed, through which tools, in what order, and whether anything was altered afterward.  For added privacy for producers, an optional veil encrypts entry bodies to recipient keys while a minimal header stays readable, so records can be routed and verified without being disclosed.

## 3. Intentions of Usage.

The envelope format has multiple usages that the format may support, depending on the intended application and depth of implementation across services.  The production method of the envelopes and their genesis chain records and nested containability and various content-lock and veil modes produces a wide array of implementations beneficial to the present landscape of digital creation and distribution.  The following will outline some considered usages and their implementations within the DXE format.

### a. Original Attribution.

Regardless of the moral or political position taken on the present emergence of rapid computational creative tools in the form of generative AI and otherwise, the original concept of a creation can be retained through the genesis-historic system contained within the envelope, with fingerprint keys connected to the user who is actively creating and a public record stores the creation and legacy records for each new and forked dxe file.

Whether with AI assisted tools or through another creative application, the known fingerprint of the creator is encoded into every record enacted upon a DXE file and retained, even as the content evolves over time.

### b. Hand-Produced vs AI/SI Generative.

A battle currently rages between those who produce their materials through manual, hand-generative methods and the emergent AI-creators who may have previously lacked the required knowledge or skills through any limited ability that prevented them previously from generative creative works from their imagination.  The quality of the produced imaginal works which utilize generative AI or other compositional tools that remix existing creative outputs continues to improve, progressively becoming unrecognizable as generated rather than hand produced.

Rather than limiting the definition of art or creativity, or policing the stylistic approaches taken, and whist being aware that attribution to the method of production of a creative work is important especially for those who put personal time-cost labor into their creations, a properly divided fingerprint for the creator is kept separately from the tool they are using to produce their content.

To present an example case, let us observe a dxe file produced from a software such as Ibis Paint, with record of the time-spend production the creator invested, versus a generative imagination model such as Grok Imagine.

**Envelope A, made in Ibis Paint**
While using Ibis Paint, each major session closure records a new append-record to the history pip, containing the details of stroke count and time spent in the tool with that piece of content.  Attachment of the current tool’s version number and particular note implementation would be defined by the providing tool, allowing various alternative methods to recording time-effort to the history and production records of the dxe content.

Example records (not true record entries, for visualizing only):
`aleph0.00 	kind=genesis		note="BoxMan sketch"   signed: author(example-author) + generator(ibispaint/12.1)`
`aleph0.01	kind=checkpoint	note="session close, 42 min, 1,180 strokes"   signed: author + generator`
`aleph0.02  	kind=checkpoint 	note="hard save, 1 h 15 min, 2,904 strokes"   signed: author + generator`
`aleph0.03  	kind=checkpoint 	note="final, 2 h 03 min total"   signed: author + generator`

**Envelope B, made in Grok Imagine**
While using Grok Imagine, each new prompt is considered a genesis of creation. Selection and regeneration are stored as change records; in the same way time and brush-stroke data are stored for when using a tool such as Ibis Paint.  Storing both the creator’s key and the generator’s key gives correct attribution rights to both the creative imagination of the prompter, and the technical capability of the tool and its attributions.

Example records (not true record entries, for visualizing only):
`aleph0.00  kind=genesis	      	note="BoxMan concept"		signed: author(example-author)`
`aleph0.01  kind=generation	note="prompt: 'box man waving, ink style' model: imagine · 4 outputs"   signed: author + generator(grok-imagine)`
`aleph0.02  kind=selection	note="picked output 3" 		signed: author`
`aleph0.03  kind=generation	note="regenerate from 3, 'add hat' · 4 outputs" signed: author + generator`
`aleph0.04  kind=selection   	note="picked output 2, final"	signed: author`

### c. Controlled Licensing and Usage Rights

A provided lock-tab mechanism provides the current editor/creator of a dxe file to set the file to a set of lock modes (the "diskette lock"). This diskette lock mechanism allows a creator to define the rights of read and write on the dxe, from the most limited (read-only for only an authorized fingerprint key) to the most open (full modification read and write access).  Modifiers of existing material may choose to change the diskette lock but may only modify the lock to be more limited, and never less limited, than the original genesis lock applied to the material on its genesis aleph chain.

This unique combination allows a creator to produce both limited read-only works for sharing with their communities or wider base materials they wish to share but be remembered as the originating point of, and that for later adopters of one dxe which was open-ended to close their variant of that dxe without retroactively removing the open license of the originating file, nor erasing the provenance in which it emerged from.

### d. Secure Data Transfer

Secure transmission of IP, confidential, or otherwise personal data is another primary use of the dxe format.  With the secure signed key of the creator determining the authenticity of the package, its interior crypto records and hash histories ensuring no tampering has taken place since the dxe was sealed and viewed elsewhere, and the ability to require the opening receiver have an approved key, the dxe format provides a deep functionality for transmitting information across open data networks with reduced ability for hackers to secure the interior of the file, or redistribute it without tampering with the envelope.  Implementations

### e. Collaborative Redistribution and Remixing

Coming soon.

## 4. Genesis and Tracked Production.

Coming soon.

## Conclusion

[WIP — to be written]

---

*The technical specification (Section 5, Technical Breakdown) is in [SPEC.md](SPEC.md).*
