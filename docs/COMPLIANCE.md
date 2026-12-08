# Open compliance items

Items left from the compliance audits of PR #10, with the proposed handling and why each waits. None is a known regression.

## Done

- **RSASSA-PSS signatures** and **signed attributes out of DER order**: the library fails both (tests confirm it), so `integrity.verifyRaw` verifies them from the encoding; out-of-order attributes are noted as a format deviation. Timestamp tokens signed with PSS still go through the timestamp library and show as needing review.
- **BER-encoded CMS with a key-identifier signer**: `readShape` reads BER, so it needs review like the DER form.
- **The LOTL without a NextUpdate**: refused like a national list; the lists verified before stay in use and the refresh is retried hourly.
- **Qualified timestamps** listed through the issuing CA, and **trusted-list expiry while the app runs**.
- **The validator and the viewer reading the file differently.** The `/XRefStm` findings were cases of a wider problem: digitorus/pdf (validation) and PDF.js (display) are different parsers. Instead of rules against each disagreement found, the bytes after the signed revision are now accepted only in the shape PDF writers produce (`changes.shapeProblem`, `shape.go`), and anything else is reported as a change ("objects only some PDF apps read were added"):
  - objects (`N G obj … endobj`), each written once per revision; a stream's direct or indirect `/Length` must end exactly at `endstream`;
  - one cross-reference section per revision, after its objects: a classic table of 20-byte entries and a trailer, or a cross-reference stream (decoded here, Flate with a PNG predictor or none), with only the writers' keys (`/Size /Prev /Root /Info /Encrypt /ID /DocChecksum`; never `/XRefStm`), plain values, and `/Prev` naming the previous section;
  - every entry for an object written after the signature pointing exactly at that object;
  - `startxref` with that section's offset and `%%EOF`, nothing after the last but white space, the last section being the one the reader follows;
  - object streams written after the signature listing each member once, in rising order, without `/Extends`, and every compressed entry naming the member that holds its object (also in an object stream from before the signature): when a stream lists an object twice, the reader takes the first member and PDF.js the one the entry names (the auditor's `objstm-f3index`);
  - comments only where they name no structure (`xref`, `trailer`, `obj`, `stream`, `EOF`): iText's `%iText-Core-8.0.5` passes, decoys do not.

  Checked against the auditor's six rounds of attack files (every attack reported; `testdata/adversarial`), the auditor's 53 writer files (pyHanko, MuPDF, PDFBox, iText over five bases; `testdata/writers`) and your Acrobat files: no real writer's update is refused except iText's on a hybrid original (`/XRefStm`, set aside). `TestShape`, `TestShapeXrefStream`, `TestShapeObjectStream` and `TestXRefStmValueForms` cover it with fixtures built in the test; `validate.TestAdversarial` and `TestWriters` run every attack and writer file on each test run.
- **A hidden widget made visible**: a field change, not a form fill.
- **`/AcroForm /DR` and `/DA`**: fonts and resources added under new names are still fine (signers add them); a name removed or given another resource, or a changed default appearance, is a form fill.

## 1. Delegated OCSP responder without id-pkix-ocsp-nocheck

**Today:** `ocsp-nocheck` is honoured; without it the responder is refused only when a CRL in the pool shows it revoked. RFC 6960 4.2.2.2.1 has the client check the responder's certificate "by some means". Almost every responder carries nocheck, so few documents are concerned.

**Proposal:**
- All profiles: look for evidence on the responder's certificate (CMS and DSS pool, then online when online checks are on).
- No evidence: strict profile, the OCSP answer counts as unavailable; standard and lenient keep it, with a note in the revocation detail (as the usual checks do).

**Why not now:** it would change the result for almost no real document, since responders nearly always carry nocheck, and it adds online lookups to every validation that meets such a responder. Do it if a document turns up whose responder lacks nocheck.

## 2. Reading the standards

Change code only where the text clearly requires it; cite the clause in a comment either way.

**Why not now:** what Refulgo eSign writes already matches what the usual signing apps write and what validators accept, so the likely outcome is clause citations in comments, not code changes. It is reading work (EN 319 142-1, ISO 32000-2), worth doing when the citations are needed, for example for a certification or an external review.

- **adbe-revocationInfoArchival in ETSI.CAdES.detached.** Keep producing it (it is how most PDF apps embed validation data, and what `sign` relies on for locked and XFA documents) and keep accepting it. If EN 319 142-1 excludes it from the baseline signatures, add a `Deviations` note, which needs review in the strict profile only.
- **FieldMDP `/P`.** ISO 32000-2 defines `/P` on the field's lock dictionary (`/SigFieldLock`). `sign` writes it there and in the FieldMDP `/TransformParams`, as the usual signing apps do for "lock document after signing". Check the ISO tables, keep writing both, and read it from either.
- **`/Extensions /ESIC` level 1.** `sign` writes `/ESIC << /BaseVersion /1.7 /ExtensionLevel 1 >>` with a DSS or document timestamp on PDF 1.x. Confirm the value against EN 319 142-1 and cite the clause. Low risk: readers ignore extensions they do not know.

## 3. From the second re-audit

- **Catalog references to an undefined object.** The audit reports `/OpenAction`, `/OCProperties`, `/AA`, `/Names`, `/Outlines` still passing when an update only defines the missing object; `TestDanglingReferenceElsewhere` catches `/OpenAction` and `/OCProperties`. Needs the audit's document to see what differs. `/Metadata` is a metadata change (always allowed) by design. **Why not now:** it cannot be fixed without reproducing it; ask the auditor for the file.
- **A full-page widget given a new opaque appearance.** A new appearance is what filling in a field writes; telling an abusive one apart would need a guess (a widget much larger than its field needs). **Why not:** any such rule would also flag genuine form fills, and the change is still listed as a form fill of that field, so it is not hidden.
- **Hybrid updates.** Any classic update section carrying `/XRefStm`, or a `#` in its trailer, is reported as a change: the reader ignores `/XRefStm`, and trailers are judged on their raw bytes. A real writer appending hybrid updates to a signed file would trip this; no such file has been seen yet. **Why not now:** it is a false positive, not a gap (the document is flagged, not passed), and the reader cannot see those objects to compare them. Revisit when a real file shows it.

## 4. Deliberate

- **Missing evidence on the timestamp authority's certificate** is a note in the standard and lenient profiles, a warning in the strict one. **Why:** it matches what the usual checks show; the strict profile is there for those who need ETSI's stricter reading.
- **Trusted-list status read at signing time only**, not also when the certificate was issued (ETSI TS 119 615, 4.4). **Why:** the same reason; marked in `qualified.Signature`.

## 5. One parser

The shape check removes the room for the two parsers to disagree about where sections and revisions are, and which object-stream member each entry names. It does not read an object's own content (inline values), so the last two audit rounds tested whether the parsers read it alike, inside object-stream members, where the shape check reads only the header:

- **Repeated keys** (also spelled with `#` codes, `/Cont#65nts`): both parsers decode `#` codes and keep the last value, so they agree. The update is reported when the value kept differs from the signed one, and is a true no-change otherwise (PDF.js then shows the signed page too).
- **Number forms** (`0060`, generation `00`) and **a comment inside a reference**: read alike, reported.
- **Keys with unusual `#` codes** (NUL, space, `/`, `(`, `<`, `#`) and **string escapes**: the validator sees an added key and reports the update; PDF.js shows the signed page. Safe direction.

No round found a case where the validator reports no change and the viewer shows other content. The reason is structural: to report no change, digitorus/pdf must read every changed object exactly as signed, so a disagreement can only hide where the two parsers resolve the same bytes to different values, and the rules they share (last key wins, `#` decoding, number and comment lexing) leave no such case found. The shape check refuses repeated keys in objects written directly but not inside members; that would change nothing today, since both parsers keep the last. Revisit if PDF.js changes how it reads them.
