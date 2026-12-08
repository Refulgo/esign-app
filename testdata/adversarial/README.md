# Adversarial documents

The auditor's bypass files from the compliance audits of PR #10. They are signed with the throwaway test PKI ("Refulgo eSign Tests") and hold no personal data.

Each attack is an update appended after a signature (mostly a DocMDP P=1 certification). It tries to make the validator (digitorus/pdf) and the viewer (PDF.js) read the page differently, so that the viewer shows content the signer never saw while the validator reports no change.

`validate.TestAdversarial` checks every file:
- each attack must report a disallowed change, or fail to open;
- the signed baselines (`*-signed.pdf`) and the updates both parsers read alike (`dupkey-member-rev`, `name-hex-dup-benignlast`) must stay clean.

| Folder | Round | What it tries |
|---|---|---|
| `1-xrefstm/` | 4th audit | `/XRefStm` in the trailer, spelled as a reference, a float or a comment |
| `2-startxref/` | 5th | `startxref` decoys in comments, names, strings |
| `3-eof/` | 6th | `%%EOF` decoys, two `startxref` pointers |
| `4-objstm-member/` | after the shape check | An object stream listing an object twice (`objstm-f3index`) |
| `5-objstm-xref/` | after the object-stream fix | Duplicate `/Index` entries, indirect `/Length`, `/Extends`, duplicate keys in members, `/Size` boundary |
| `6-inline-values/` | same | `#` codes in names, number forms, comments inside references, string escapes, inside object-stream members |

`MANIFEST-5-6.md` gives each file of rounds 5 and 6 with the validator's verdict and what PDF.js shows; `repro-5-6/` rebuilds them. Each earlier round has its own README and repro test.

The repro tests are kept as the auditor wrote them. Go ignores `testdata`, so they never build. They hold paths from the auditor's machine: fix those before running one.
