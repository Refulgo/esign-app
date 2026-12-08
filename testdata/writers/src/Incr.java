import java.io.*;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.*;
import org.apache.pdfbox.pdmodel.*;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.interactive.annotation.*;
import com.itextpdf.kernel.pdf.*;
import com.itextpdf.kernel.pdf.annot.PdfTextAnnotation;

/** Adds a Text annotation to page 1 of a signed file as an incremental update: Incr pdfbox|itext in out */
public class Incr {
    public static void main(String[] a) throws Exception {
        if (a[0].equals("pdfbox")) {
            try (PDDocument d = Loader.loadPDF(new File(a[1])); OutputStream o = new FileOutputStream(a[2])) {
                PDPage p = d.getPage(0);
                PDAnnotationText t = new PDAnnotationText();
                t.setRectangle(new PDRectangle(480, 780, 20, 20));
                t.setContents("Corpus comment by PDFBox"); t.setTitlePopup("Corpus reviewer");
                p.getAnnotations().add(t);
                t.getCOSObject().setNeedToBeUpdated(true);
                COSBase an = p.getCOSObject().getDictionaryObject(COSName.ANNOTS);
                if (an instanceof COSUpdateInfo u) u.setNeedToBeUpdated(true);
                p.getCOSObject().setNeedToBeUpdated(true);
                d.saveIncremental(o);
            }
        } else {
            try (PdfDocument d = new PdfDocument(new PdfReader(a[1]), new PdfWriter(a[2]), new StampingProperties().useAppendMode())) {
                PdfPage p = d.getPage(1);
                PdfTextAnnotation t = new PdfTextAnnotation(new com.itextpdf.kernel.geom.Rectangle(510, 780, 20, 20));
                t.setContents("Corpus comment by iText"); t.setTitle(new PdfString("Corpus reviewer"));
                p.addAnnotation(t);
            }
        }
    }
}
