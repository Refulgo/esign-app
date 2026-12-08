package sign

import (
	"bytes"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

func place(t *testing.T, doc []byte, p Placement) (string, int, [4]float64) {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	field, page, rect, err := p.place(rdr, pdfsig.ReadWith(rdr, bytes.NewReader(doc), int64(len(doc))))
	if err != nil {
		t.Fatal(err)
	}
	return field, page, rect
}

func TestPlacement(t *testing.T) {
	p := Placement{Width: 200, Height: 60}
	// A4 portrait (595 × 842): bottom-right, 36 pt from the edges.
	if _, page, rect := place(t, testutil.BlankPDF(), p); page != 1 || rect != [4]float64{359, 36, 559, 96} {
		t.Errorf("bottom-right: page %d, %v", page, rect)
	}
	p.Corner = "top-left"
	if _, _, rect := place(t, testutil.BlankPDF(), p); rect != [4]float64{36, 746, 236, 806} {
		t.Errorf("top-left: %v", rect)
	}
	// Shown turned 90° clockwise, the page reads 842 × 595: the reader's
	// bottom-right corner is the page's top-right, and the box is 60 wide
	// and 200 tall in page space.
	p.Corner = ""
	if _, _, rect := place(t, testutil.RotatedPDF(90), p); rect != [4]float64{499, 606, 559, 806} {
		t.Errorf("rotated 90°: %v", rect)
	}
	// An empty field wins when asked for.
	p.EmptyField = true
	if field, page, _ := place(t, testutil.BlankSigFieldPDF(), p); field != "Approval" || page != 0 {
		t.Errorf("empty field: %q page %d", field, page)
	}
}
