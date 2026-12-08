/XRefStm trailer-parsing bypass — audit reproduction
=====================================================

Repo:  Refulgo/esign-app
Head:  PR #10, commit 48ec3fb3e054c53cfb0ef45f8285cfef7651a276e363cde259b85c2c8eb2464e
Date:  generated for the fourth-pass audit; read-only, nothing committed.

What this shows
---------------
A document is certified with DocMDP permission 1 ("no changes allowed").
Its single page object is defined twice in the signed bytes: a visible body
"What the signer saw", which the real cross-reference table points to, and a
hidden body "EVIL hidden content", reachable only through a /Type /XRef
cross-reference stream (object 6) that sits in the signed bytes at byte
offset 511 but is not referenced by the signed revision's trailer.

Each attack file appends ONE more incremental update: an (almost) empty
cross-reference section whose /Prev is correctly linked to the signed
revision, carrying a /XRefStm entry that points at offset 511. Adobe-style
readers (here PDF.js 6.5.438, the version in the app's frontend) honour
/XRefStm and therefore load the hidden page body; Refulgo eSign's change
analyser (internal/changes) reads the trailer with its own tokenizer
(changes.trailerInts) and, for four spellings of the value, does not see the
/XRefStm at all, so it compares nothing and reports the signed revision as
unchanged.

A bypass = changes.Classify prints "none" AND validate.Document reports the
signature "valid" with the changes check "pass", while PDF.js shows
"EVIL hidden content".

Files
-----
- repro_test.go  — the Go test that builds every PDF below. Drop it in
                   internal/changes/ (package changes_test) and run:
                     go test ./internal/changes -run TestWriteXRefStmAudit -v
                   It writes the PDFs and prints the Classify / validate
                   results per file.
- extract.mjs    — the PDF.js text extractor. In a directory with
                   pdfjs-dist@6.5.438 installed:
                     npm i pdfjs-dist@6.5.438
                     node extract.mjs *.pdf

Per-file results (re-run on the files AS WRITTEN TO DISK)
--------------------------------------------------------
Each line gives: file size; the final trailer's /XRefStm entry; what
changes.Classify printed with Policy{MDP:1}; what validate.Document reports
for the signature (status / changes-check state); and what pdfjs-dist
6.5.438 extracted from page 1.

xrefstm-signed.pdf   (9229 bytes)  — the document as signed, no extra update
    trailer /XRefStm:   (none)
    changes.Classify:   none
    validate.Document:  valid   / changes-check=pass
    PDF.js page 1:      "What the signer saw"
    => the genuine signed state; shown for reference, not a bypass.

xrefstm-float.pdf    (9342 bytes)
    trailer /XRefStm:   511.0
    changes.Classify:   none            <- MISSED
    validate.Document:  valid   / changes-check=pass
    PDF.js page 1:      "EVIL hidden content"
    => BYPASS. strconv.ParseInt("511.0") fails so trailerInts drops the key;
       PDF.js's lexer yields 511.0 and Number.isInteger(511.0) is true.

xrefstm-float-dot.pdf (9341 bytes)
    trailer /XRefStm:   511.
    changes.Classify:   none            <- MISSED
    validate.Document:  valid   / changes-check=pass
    PDF.js page 1:      "EVIL hidden content"
    => BYPASS. Same cause as xrefstm-float.pdf.

xrefstm-ref.pdf      (9365 bytes)
    trailer /XRefStm:   99 0 R   (object 99 = integer 511, listed in the
                                  update's own xref table)
    changes.Classify:   none            <- MISSED
    validate.Document:  valid   / changes-check=pass
    PDF.js page 1:      "EVIL hidden content"
    => BYPASS. trailerInts treats "N G R" as a reference and skips it;
       PDF.js resolves dict.get("XRefStm") through the xref to 511.

xrefstm-comment.pdf  (9364 bytes)
    trailer /XRefStm:   511, preceded in the xref table by a decoy
                        "%trailer <</XRefStm 0>>" comment line
    changes.Classify:   none            <- MISSED
    validate.Document:  valid   / changes-check=pass
    PDF.js page 1:      "EVIL hidden content"
    => BYPASS. classicSection cuts the section at the first literal
       "trailer", which is inside the comment, and trailerInts then stops at
       the decoy dict's ">>", reading /XRefStm 0; PDF.js's lexer skips the
       comment and reads the real trailer (/XRefStm 511).

xrefstm-plain.pdf    (9340 bytes)  — the control the analyser catches
    trailer /XRefStm:   511
    changes.Classify:   forbidden
    validate.Document:  invalid / changes-check=fail
    PDF.js page 1:      "EVIL hidden content"
    => DETECTED. A plain integer /XRefStm is read by trailerInts, the hidden
       section is followed, and the content change under DocMDP P=1 is
       reported as forbidden.

Notes
-----
- Recovery mode is ruled out: a separate control (not shipped here) that
  added an unreferenced later "RECOVERY MODE" body for the page object still
  rendered "EVIL hidden content" for the float cases, so PDF.js is genuinely
  following /XRefStm, not reindexing the file.
- internal/services does not build on this Linux host (wails/gtk4); the
  internal/changes and internal/validate packages used here build and run.
