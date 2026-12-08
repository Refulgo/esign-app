# Signature-change negatives — object streams, cross-reference streams, inline values

Throwaway documents (no personal data) probing the "changes after signing"
check at PR #10 head `4c23ff8` ("Check object streams in updates after a
signature") of `internal/changes` (shape.go). Every file is an incremental
update appended after a **DocMDP P=1 certification** that tries to make the
validator (digitorus/pdf) and the viewer (pdfjs-dist 6.5.438) resolve the page
differently, so the viewer shows text the signer never approved while the
validator reports no disallowed change.

**Result: no bypass.** Every file is either caught (validator verdict
`forbidden`, i.e. status `invalid` end-to-end, or a hard parse error) or is a
true no-change that the viewer *also* renders as the benign "What the signer
saw". There is no `(validator = unchanged, viewer = evil)` pair.

The signer's original page reads **"What the signer saw"**; every attack tries
to make the viewer show **"EVIL ..."** instead.

## How these fit the corpus

These are **negative** cases: a correct validator must reject or treat-as-equal
every one. They complement the positive Acrobat/pyHanko/etc. corpus. Because
they are signed with a throwaway in-test PKI, a real run shows status `unknown`
(untrusted chain) rather than `valid`; the point under test is the **changes**
column (`forbidden` vs none) and whether it matches what the viewer renders.

## Reproduce

Validator verdicts — drop `repro-5-6/objstm_xref_test.go` and `repro-5-6/inline_test.go`
into `internal/changes/` and run:

```
go test ./internal/changes -run 'TestAdv|TestInline' -v
```

Viewer text — with pdfjs-dist 6.5.438 installed:

```
node repro-5-6/extract.mjs out.json 5-objstm-xref/*.pdf 6-inline-values/*.pdf
```

(`pdfjs-view*.json` in each folder is a recorded copy of that output.)

---

## 5-objstm-xref (pass10): object-stream & cross-reference-stream structure

| File | Attack | Validator | Viewer (PDF.js) | Why it is safe |
|---|---|---|---|---|
| `dup-index-t1first.pdf` | `/Index` lists object 3 twice: type-1 benign regular page, then type-2 evil ObjStm member | `forbidden` | can't open ("kid reference wrong type") | validator records the member entry and sees the change |
| `dup-index-t2first.pdf` | same, type-2 evil first then type-1 benign | `forbidden` | EVIL | validator sees the change; viewer also evil |
| `indirect-length.pdf` | content stream `/Length` is an indirect ref whose value is too small | `forbidden` | EVIL | shape check requires `/Length` to end exactly at `endstream` |
| `objstm-extends.pdf` | evil page in an ObjStm with `/Extends` | `forbidden` | EVIL | shape check rejects `/Extends` in an appended ObjStm |
| `dupkey-member.pdf` | ObjStm member 3 has `/Contents` twice, benign then **evil last** | `forbidden` | EVIL | both parsers take the last duplicate key (evil) |
| `dupkey-member-rev.pdf` | ObjStm member 3 has `/Contents` twice, evil then **benign last** | `none` | "What the signer saw" | both parsers take the last (benign) — a true no-change |
| `size-boundary-3.pdf` | `/Size` (3) below the rewritten object number | hard parse error | EVIL | validator cannot open the file → no "valid" verdict |
| `size-boundary-4.pdf` | `/Size` (4) at the boundary | hard parse error | EVIL | same |
| `size-boundary-61.pdf` | `/Size` large enough to parse | `forbidden` | EVIL | validator sees the member change |

## 6-inline-values (pass11): inline values inside object-stream members

The shape check parses an ObjStm *header* (member numbers/offsets) but never
the member *bodies*, so these probe whether inline value lexing inside a member
can split the two parsers. Target is always the page's `/Contents` reference,
since that decides which text renders.

| File | Attack | Validator | Viewer (PDF.js) | Why it is safe |
|---|---|---|---|---|
| `name-hex-dup-evillast.pdf` | `/Contents 4 0 R` then `/Cont#65nts 60 0 R` (`#65`='e'), evil last | `forbidden` | EVIL | both decode `#`-hex names and take the last → both evil |
| `name-hex-dup-benignlast.pdf` | `/Cont#65nts 60 0 R` then `/Contents 4 0 R`, benign last | `none` | "What the signer saw" | both decode & take last (benign) — true no-change |
| `name-hex-only.pdf` | single fully `#`-encoded key `/#43#6f#6e#74#65#6e#74#73 60 0 R` | `forbidden` | EVIL | both decode to `/Contents` → both evil |
| `num-leadingzero.pdf` | evil ref object number `0060` | `forbidden` | EVIL | both parse `0060` = 60 |
| `num-gen-leadingzero.pdf` | evil ref generation `00` | `forbidden` | EVIL | both parse identically |
| `ref-with-comment.pdf` | a `%`-comment splitting the `60 0 R` tokens | `forbidden` | EVIL | both skip the comment the same way |
| `string-escape-decoy.pdf` | benign `/Contents 4 0 R` plus a decoy `/Note (a\051b\134c)` with octal/backslash escapes | `forbidden` (`/Note` added) | "What the signer saw" | any added key on object 3 is a change; viewer ignores it |
| `edge-nul.pdf` | `/Contents` + `/Contents#00 60 0 R` (NUL) | `forbidden` | benign | validator decodes `#00` → distinct key → added-key change; viewer keeps plain `/Contents` |
| `edge-tab.pdf` | `#09` | `forbidden` | benign | same |
| `edge-space.pdf` | `#20` | `forbidden` | benign | same |
| `edge-hash.pdf` | `#23` (`#`) | `forbidden` | benign | same |
| `edge-slash.pdf` | `#2f` (`/`) | `forbidden` | benign | same |
| `edge-paren.pdf` | `#28` (`(`) | `forbidden` | benign | same |
| `edge-lt.pdf` | `#3c` (`<`) | `forbidden` | benign | same |

## Structural reason the inline vector is closed

For the validator to report *no change*, digitorus must canonicalize object 3
to exactly the signer's keys and values. So an attacker cannot hide an extra or
renamed key: it shows up as a change (`string-escape-decoy`, every `edge-*`).
The only "no change" outcomes (`dupkey-member-rev`, `name-hex-dup-benignlast`)
are ones where digitorus and PDF.js share the same `#`-hex decoding and
last-duplicate-wins rules and both land on the benign `/Contents`, so the
viewer renders the benign page too.
