// PDF.js text extraction for the /XRefStm audit PDFs.
//
//   npm i pdfjs-dist@6.5.438
//   node extract.mjs *.pdf
//
// Prints each file's first-page text content as pdfjs-dist 6.5.438 renders
// it (the version in the app's frontend/package.json).
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";
import fs from "fs";
for (const f of process.argv.slice(2)) {
  try {
    const pdf = await getDocument({ data: new Uint8Array(fs.readFileSync(f)), verbosity: 0 }).promise;
    const tc = await (await pdf.getPage(1)).getTextContent();
    console.log(f.split("/").pop().padEnd(24), JSON.stringify(tc.items.map(i => i.str).join(" ")));
  } catch (e) { console.log(f.split("/").pop(), "ERR", e.message); }
}
