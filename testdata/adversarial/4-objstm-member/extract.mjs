// Page 1 text of each file as pdfjs-dist 6.5.438 reads it: node pdfjs.mjs out.json files...
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";
import fs from "fs";
const out = {};
for (const f of process.argv.slice(3)) {
  const name = f.split("/").pop();
  try {
    const pdf = await getDocument({ data: new Uint8Array(fs.readFileSync(f)), verbosity: 0 }).promise;
    const page = await pdf.getPage(1);
    const tc = await page.getTextContent();
    const annots = (await page.getAnnotations()).map(a => a.subtype + (a.fieldName ? ":" + a.fieldName + (a.fieldValue ? "=" + a.fieldValue : "") : ""));
    out[name] = { pages: pdf.numPages, text: tc.items.map(i => i.str).join(" ").replace(/\s+/g, " ").trim(), annotations: annots };
  } catch (e) { out[name] = { error: e.message }; }
}
fs.writeFileSync(process.argv[2], JSON.stringify(out, null, 1));
