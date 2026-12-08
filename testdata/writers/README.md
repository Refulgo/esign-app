# Writer corpus for Refulgo eSign (throwaway documents, no personal data)

53 signed PDFs whose incremental updates were written by pyHanko, MuPDF (PyMuPDF), Apache PDFBox and iText,
over base documents from reportlab, pikepdf/qpdf, LibreOffice and one hand-built hybrid-reference file.
All names, text and certificates are made up ("Corpus Signer One", "Corpus Test Root").

- `writers/`     the files, named `<base>.<nn>-<what>.pdf`
- `basedocs/`    the unsigned originals
- `MANIFEST.md`  one line per file: what was done, what is expected, what the validator and PDF.js showed
- `manifest.json` the same, machine-readable, with sizes and SHA-256
- `pki/`         the throwaway root (trust it manually to get "valid"), the leaf certificates and the empty CRL; no private keys
- `src/`         the generators (`pki.py`, `bases.py`, `hybrid.py`, `chains.py`, `Incr.java` + `pom.xml`, `pdfjs.mjs`)

The signatures chain to a throwaway root, so with the recorded EU lists only (as `TestCorpus` runs) their
trust is unknown; `expected.json` needs either that status or the root added as a manual certificate.

## Not generated
- qpdf / pikepdf: they cannot write an incremental update (every save rewrites the file), so they made a base document only.
- mutool, Ghostscript, pdf-lib: not installed here; MuPDF is covered through PyMuPDF, which shares its writer.
- MuPDF "incremental save with no change": it writes nothing (the file is byte-identical), so `08` changes only the document properties.
- Acrobat: yours.

## What real writers already do that matters for the allowlist
1. iText writes a comment line (`%iText-Core-8.0.5`) between the trailer and `startxref`, and keeps `/XRefStm` in the trailer of an update to a hybrid file.
2. MuPDF appends a cross-reference *stream* update to a classic-table original, and the Go reader cannot read that over the hybrid original at all.
3. MuPDF rewrites the page it annotates with `/MediaBox` rounded to single precision.
4. On tagged PDFs (LibreOffice writes them by default), iText adds the annotation to the structure tree and sets `/Tabs` on the page.
5. pyHanko and iText rewrite `/Info` or the XMP metadata with most updates; MuPDF adds a `/Popup` with each Text annotation.

## Regenerating
    python -m venv venv && . venv/bin/activate
    pip install pyhanko pikepdf pymupdf reportlab cryptography
    python src/pki.py && python src/bases.py && python src/hybrid.py && python src/chains.py
    # PDFBox / iText: mvn dependency:copy-dependencies -DoutputDirectory=lib (src/pom.xml), javac -cp 'lib/*' Incr.java,
    # then: java -cp 'lib/*:.' Incr pdfbox|itext <in> <out>
A new run makes new keys, so signatures and hashes differ.
