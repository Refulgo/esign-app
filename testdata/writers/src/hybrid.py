"""A hand-built hybrid-reference original: a classic table plus /XRefStm, with the /Info dictionary
stored only in an object stream that the cross-reference stream lists (as PDF 1.5 writers kept
1.4 readers working)."""
import pathlib, zlib
out = pathlib.Path(__file__).resolve().parent.parent / "work" / "bases" / "hand-hybrid.pdf"
buf = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n"); offs = {}
def obj(n, body):
    offs[n] = len(buf); buf.extend(b"%d 0 obj\n" % n + body + b"\nendobj\n")
def stream(d, data): return b"<< " + d + b" /Length %d >>\nstream\n" % len(data) + data + b"\nendstream"
content = b"BT /F1 14 Tf 72 780 Td (Corpus hybrid-reference document: throwaway content) Tj ET"
obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
obj(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>")
obj(4, stream(b"", content))
obj(5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
info = b"<< /Title (Corpus hybrid) /Producer (hand-built) >>"
head = b"6 0 "
obj(7, stream(b"/Type /ObjStm /N 1 /First %d" % len(head), head + info))
rows = bytes([2, 0, 0, 0, 7, 0, 0])  # object 6: compressed, in object stream 7, index 0
obj(8, stream(b"/Type /XRef /Size 9 /W [1 4 2] /Index [6 1] /Root 1 0 R /Info 6 0 R", rows))
x = len(buf)
buf.extend(b"xref\n0 9\n0000000000 65535 f \n")
for n in range(1, 9):
    buf.extend(b"0000000000 00000 f \n" if n == 6 else b"%010d 00000 n \n" % offs[n])
buf.extend(b"trailer\n<< /Size 9 /Root 1 0 R /Info 6 0 R /XRefStm %d >>\nstartxref\n%d\n%%%%EOF\n" % (offs[8], x))
out.write_bytes(buf); print("hybrid ok", len(buf))
