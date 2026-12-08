"""pyHanko and PyMuPDF updates over the base documents. Every step is a separate incremental update."""
import io, json, pathlib, shutil, sys, warnings
warnings.simplefilter("ignore")
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import pdf_name as N, pdf_string as T
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers, fields, timestamps
from pyhanko.sign.fields import SigFieldSpec, MDPPerm
from pyhanko.sign.signers import PdfSignatureMetadata, PdfTimeStamper
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
from pyhanko.sign.validation import add_validation_info
from pyhanko.keys import load_cert_from_pemder, load_private_key_from_pemder
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.registry import SimpleCertificateStore
import pymupdf

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKI, BASES, OUT = ROOT / "work" / "pki", ROOT / "work" / "bases", ROOT / "writers"
OUT.mkdir(exist_ok=True)
root = load_cert_from_pemder(str(PKI / "root.cert.pem"))
def signer(n): return signers.SimpleSigner.load(str(PKI / f"signer{n}.key.pem"), str(PKI / f"signer{n}.cert.pem"), ca_chain_files=(str(PKI / "root.cert.pem"),))
S1, S2 = signer(1), signer(2)
TSA = DummyTimeStamper(load_cert_from_pemder(str(PKI / "tsa.cert.pem")), load_private_key_from_pemder(str(PKI / "tsa.key.pem"), None),
                       certs_to_embed=SimpleCertificateStore.from_certs([root]))
def vc(): return ValidationContext(trust_roots=[root], crls=[(PKI / "root.crl").read_bytes()], allow_fetching=False)

manifest = []
STRICT = True  # off for the hybrid-reference base, which pyHanko reads only then
def emit(name, data, writer, base, steps, expect):
    (OUT / name).write_bytes(data)
    manifest.append({"file": name, "writer": writer, "base": base, "steps": steps, "expected": expect})
    return data

def sign(data, who, field, certify=None, visible=False):
    w = IncrementalPdfFileWriter(io.BytesIO(data), strict=STRICT)
    meta = PdfSignatureMetadata(field_name=field, certify=certify is not None, docmdp_permissions=certify or MDPPerm.FILL_FORMS,
                                subfilter=fields.SigSeedSubFilter.PADES)
    spec = SigFieldSpec(field, on_page=0, box=(72, 560, 272, 620)) if visible else None
    out = io.BytesIO()
    signers.PdfSigner(meta, signer=who, new_field_spec=spec).sign_pdf(w, output=out)
    return out.getvalue()

def empty_field(data, field):
    w = IncrementalPdfFileWriter(io.BytesIO(data), strict=STRICT)
    fields.append_signature_field(w, SigFieldSpec(field, on_page=0, box=(320, 560, 520, 620)))
    out = io.BytesIO(); w.write(out); return out.getvalue()

def first_page(w):
    node = w.root["/Pages"]
    while node.get("/Type") != "/Page":
        node = node["/Kids"][0].get_object()
    return node

def fill(data, name, value):
    w = IncrementalPdfFileWriter(io.BytesIO(data), strict=STRICT)
    form = w.root["/AcroForm"]
    for ref in form["/Fields"]:
        f = ref.get_object()
        if f.get("/T") == name:
            rect = [float(x) for x in f["/Rect"]]
            ap = generic.StreamObject({N("/Type"): N("/XObject"), N("/Subtype"): N("/Form"),
                                       N("/BBox"): generic.ArrayObject(map(generic.FloatObject, [0, 0, rect[2] - rect[0], rect[3] - rect[1]])),
                                       N("/Resources"): form.raw_get("/DR")},
                                      stream_data=b"/Tx BMC q BT /Helv 10 Tf 0 g 2 6 Td (" + value.encode() + b") Tj ET Q EMC")
            f[N("/V")] = T(value)
            f[N("/AP")] = generic.DictionaryObject({N("/N"): w.add_object(ap)})
            w.update_container(f)
            break
    else:
        raise KeyError(name)
    out = io.BytesIO(); w.write(out); return out.getvalue()

def annotate(data):
    w = IncrementalPdfFileWriter(io.BytesIO(data), strict=STRICT)
    page = first_page(w)
    annot = generic.DictionaryObject({N("/Type"): N("/Annot"), N("/Subtype"): N("/Text"), N("/Name"): N("/Comment"), N("/F"): generic.NumberObject(4),
                                      N("/Rect"): generic.ArrayObject(map(generic.NumberObject, [400, 780, 420, 800])),
                                      N("/Contents"): T("Corpus comment added after signing"), N("/T"): T("Corpus reviewer")})
    ref = w.add_object(annot)
    if "/Annots" in page:
        arr = page["/Annots"]; arr.append(ref); w.update_container(arr)
    else:
        page[N("/Annots")] = generic.ArrayObject([ref]); w.update_container(page)
    out = io.BytesIO(); w.write(out); return out.getvalue()

def dss(data):
    r = PdfFileReader(io.BytesIO(data), strict=STRICT)
    out = io.BytesIO()
    add_validation_info(r.embedded_signatures[-1], vc(), output=out)
    return out.getvalue()

def doc_timestamp(data):
    w = IncrementalPdfFileWriter(io.BytesIO(data), strict=STRICT)
    out = io.BytesIO()
    PdfTimeStamper(TSA).timestamp_pdf(w, "sha256", validation_context=vc(), output=out)
    return out.getvalue()

def mupdf(data, change):
    tmp = ROOT / "work" / "mupdf.pdf"; tmp.write_bytes(data)
    d = pymupdf.open(tmp)
    if change:
        a = d[0].add_text_annot((450, 760), "Corpus comment by MuPDF"); a.set_info(title="Corpus reviewer"); a.update()
    else:  # MuPDF writes nothing at all for an incremental save without a change: a properties-only one
        m = d.metadata; m["keywords"] = "corpus"; d.set_metadata(m)
    d.saveIncr(); d.close()
    return tmp.read_bytes()

def attempt(name, fn, *a):
    try:
        return emit(name, fn(), *a)
    except Exception as e:  # noqa: a writer refusing a case is a result too
        manifest.append({"file": name, "writer": a[0], "base": a[1], "steps": a[2], "expected": None, "not_generated": f"{type(e).__name__}: {e}"[:300]})
        print("  skipped", name, type(e).__name__, str(e)[:160]); return None

OK = "signature 1 valid, no change"
for base, has_form in (("rl-classic", True), ("pike-xrefstream", True), ("lo-default", False), ("lo-pdfa1", False), ("hand-hybrid", False)):
    b = (BASES / f"{base}.pdf").read_bytes(); P = "pyHanko 0.38.2"
    print(base)
    STRICT = base != "hand-hybrid"
    s1 = attempt(f"{base}.01-approval.pdf", lambda: sign(b, S1, "Sig1", visible=True), P, base, ["approval signature (Sig1, visible, PAdES)"], OK)
    if s1 is None: continue
    attempt(f"{base}.02-second-signature.pdf", lambda: sign(s1, S2, "Sig2"), P, base, ["approval signature", "second approval signature (Sig2, new invisible field)"], "both valid; signature 1: allowed (signature added)")
    if has_form:
        attempt(f"{base}.03-form-fill.pdf", lambda: fill(s1, "Name", "Ana Test"), P, base, ["approval signature", "form fill: /V and a new appearance for Name"], "signature 1 valid; allowed: form fill (Name)")
    attempt(f"{base}.04-annotation.pdf", lambda: annotate(s1), P, base, ["approval signature", "Text annotation added to page 1"], "signature 1 valid; allowed: annotation added")
    d1 = attempt(f"{base}.05-dss.pdf", lambda: dss(s1), P, base, ["approval signature", "validation data (DSS with VRI: certificates and a CRL)"], "signature 1 valid; allowed: validation data")
    if d1:
        attempt(f"{base}.06-doc-timestamp.pdf", lambda: doc_timestamp(d1), P, base, ["approval signature", "DSS", "document timestamp (and its DSS update)"], "signature 1 valid; allowed: validation data, document timestamp; timestamp valid")
    M = "PyMuPDF 2.2 (MuPDF), incremental save"
    attempt(f"{base}.07-mupdf-annotation.pdf", lambda: mupdf(s1, True), M, base, ["approval signature (pyHanko)", "MuPDF incremental save with a Text annotation"], "signature 1 valid; allowed: annotation added")
    attempt(f"{base}.08-mupdf-properties.pdf", lambda: mupdf(s1, False), M, base, ["approval signature (pyHanko)", "MuPDF incremental save changing only the document properties (keywords)"], "signature 1 valid; allowed: document properties")
    if has_form:
        prep = empty_field(b, "Sig2")
        c = attempt(f"{base}.09-certified-p2.pdf", lambda: sign(prep, S1, "Sig1", certify=MDPPerm.FILL_FORMS, visible=True), P, base, ["empty signature field Sig2 added", "certification signature, DocMDP P=2 (Sig1)"], "certification valid, no change")
        if c:
            cf = attempt(f"{base}.10-certified-p2-fill.pdf", lambda: fill(c, "Notes", "Filled after certifying"), P, base, ["certification P=2", "form fill (Notes)"], "certification valid; allowed: form fill (Notes)")
            if cf:
                attempt(f"{base}.11-certified-p2-fill-signature.pdf", lambda: sign(cf, S2, "Sig2"), P, base, ["certification P=2", "form fill (Notes)", "approval signature in the existing field Sig2"], "both valid; certification: allowed: form fill, signature in an existing field")
(ROOT / "work" / "manifest.json").write_text(json.dumps(manifest, indent=1))
print(len([m for m in manifest if m.get("expected")]), "written,", len([m for m in manifest if not m.get("expected")]), "skipped")
