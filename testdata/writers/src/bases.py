"""Base documents: reportlab (classic table, form fields), pikepdf (xref stream + object streams), LibreOffice."""
import pathlib, subprocess, pikepdf
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
W = pathlib.Path(__file__).resolve().parent.parent / "work"
B = W / "bases"; B.mkdir(exist_ok=True)

def form(path):
    c = canvas.Canvas(str(path), pagesize=A4)
    c.setTitle("Corpus form"); c.setAuthor("Corpus generator")
    c.setFont("Helvetica", 14); c.drawString(72, 780, "Corpus test form: throwaway content")
    c.setFont("Helvetica", 10); c.drawString(72, 742, "Name"); c.drawString(72, 702, "Notes"); c.drawString(72, 662, "Agree")
    f = c.acroForm
    f.textfield(name="Name", x=130, y=735, width=250, height=20, borderStyle="inset", forceBorder=True)
    f.textfield(name="Notes", x=130, y=695, width=250, height=20, borderStyle="inset", forceBorder=True)
    f.checkbox(name="Agree", x=130, y=658, size=14, buttonStyle="check")
    c.showPage(); c.setFont("Helvetica", 12); c.drawString(72, 780, "Second page"); c.showPage(); c.save()

form(B / "rl-classic.pdf")
with pikepdf.open(B / "rl-classic.pdf") as p:
    p.save(B / "pike-xrefstream.pdf", object_stream_mode=pikepdf.ObjectStreamMode.generate)
(W / "lo.txt").write_text("Corpus test document\n\nThrowaway content written by LibreOffice.\nSecond paragraph.\n")
for flt, out in (("pdf", "lo-default.pdf"), ('pdf:writer_pdf_Export:{"SelectPdfVersion":{"type":"long","value":"1"}}', "lo-pdfa1.pdf")):
    subprocess.run(["soffice", "--headless", "--convert-to", flt, "--outdir", str(W / "lo"), str(W / "lo.txt")], check=True, capture_output=True, timeout=180)
    (W / "lo" / "lo.pdf").rename(B / out)
for p in sorted(B.glob("*.pdf")):
    d = p.read_bytes(); tail = d[-1500:]
    kind = "hybrid" if b"/XRefStm" in tail else ("classic" if b"trailer" in tail else "xref-stream")
    print(p.name, len(d), d[:8], kind, "ObjStm" if b"/ObjStm" in d else "")
