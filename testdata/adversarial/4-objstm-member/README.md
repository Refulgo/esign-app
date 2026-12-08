# Object-stream member-resolution bypass (reproduced at PR 10 head 4365364)

The shape check (`internal/changes/shape.go`) accepts the bytes after the signed
revision in the writers' shape but does not parse an **object stream's internal
members**. When an object stream's header lists the same object number twice and
the cross-reference stream's type-2 entry names the second (evil) member,
digitorus/pdf (validation) and PDF.js (display) resolve that object differently:

- digitorus resolves object 3 to the first header member (benign) → changes check: **verdict none**
- PDF.js resolves object 3 by the xref's in-stream index (evil) → page shows **EVIL objstm f3 index**

So a DocMDP P=1 ("no changes allowed") signature is reported with no change while
the displayed page differs. Confirmed: `TestZZWhichMember` prints that digitorus
resolves object 3 /Contents = 4 (benign), PDF.js text extraction shows the evil content.

## Scope
The update must use a cross-reference **stream** (only streams carry type-2/compressed
entries), and digitorus follows /Prev stream→stream, so the signed document must already
end in an xref stream (or hybrid). Documents whose last section is a classic table are
**not** affected: appending an xref-stream update over them makes digitorus error
("xref prev stream not found"), not pass. Common signers over PDF 1.5+ originals
(Acrobat, pyHanko, anything qpdf/pikepdf-based) produce xref-stream documents.

No preparation of the signed revision is needed — the whole attack is in the appended update.

## Files
- `objstm-signed.pdf`   P=1 certified baseline (xref-stream), shows "What the signer saw"
- `objstm-f3index.pdf`  THE BYPASS: changes verdict none, PDF.js shows "EVIL objstm f3 index"
- `objstm-page.pdf`     control: plain ObjStm redefinition of object 3 — caught (forbidden, "Page 1 changed")
- `objstm-dup.pdf`      control: object 3 regular + in ObjStm — caught (forbidden)
- `repro_objstm_test.go`, `extract.mjs` (needs pdfjs-dist@6.5.438)

The signer is a throwaway PKI, so in a harness without that root the status reads
"unknown (identity warn)"; the signed baseline reads the same. The point is the
**changes check**: it passes on objstm-f3index while the content differs.

## Suggested direction
The shape check normalised where the two parsers find sections and objects; object
streams are the next layer. Options: parse each object stream in the appended bytes
and require its header to name each member once, at the index the xref gives (reject a
repeated object number or an index/header mismatch); or reject an xref type-2 entry
whose in-stream index does not match the object stream's own header. Either removes the
member-identity disagreement without needing to match PDF.js exactly.
