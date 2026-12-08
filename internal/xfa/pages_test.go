package xfa_test

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/fonts"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

func detect(t *testing.T, doc []byte) *xfa.Form {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	f := xfa.Detect(rdr)
	if f == nil {
		t.Fatal("no XFA form")
	}
	return f
}

// A flowing form goes on over as many pages as its content takes: a
// repeated section split between pages (each instance from its data, named
// item[0], item[1]…), the first pageArea once and the next one after, a
// break to a new page, each page's own content on its pages only.
func TestFlowingPages(t *testing.T) {
	doc := testutil.XFAPagesFormPDF(12)
	f := detect(t, doc)
	if p := f.Problem(); p != "" {
		t.Fatalf("problem %q", p)
	}
	if n := f.Pages(); n != 3 {
		t.Fatalf("%d pages, want 3", n)
	}
	sf := f.SignatureFields()
	if len(sf) != 1 || sf[0].Name != testutil.XFAPagesSignField || sf[0].Page != 3 {
		t.Fatalf("signature fields %+v", sf)
	}
	// Page 3 is the Rest pageArea: its content area starts 20 mm down.
	if top := 841.89 - 20/25.4*72 - 10/25.4*72; math.Abs(sf[0].Rect[3]-top) > 0.01 {
		t.Errorf("signature at %v, want its top at %v", sf[0].Rect, top)
	}

	d, err := f.Data(false)
	if err != nil {
		t.Fatal(err)
	}
	fields := d.Fields()
	if len(fields) != 12 {
		t.Fatalf("%d fields, want 12", len(fields))
	}
	for i, fl := range fields {
		want, page := fmt.Sprintf("form1[0].items[0].item[%d].TEXT[0]", i), 1
		if i >= 8 {
			page = 2
		}
		if fl.Name != want || fl.Value != fmt.Sprintf("Item %d", i+1) || len(fl.Widgets) != 1 || fl.Widgets[0].Page != page {
			t.Errorf("field %d: %+v, want %s on page %d", i, fl, want, page)
		}
	}
	// The first item of page 2 is at the top of its content area.
	if top := 841.89 - 20/25.4*72; math.Abs(fields[8].Widgets[0].Rect[3]-top) > 0.01 {
		t.Errorf("item 9 at %v, want its top at %v", fields[8].Widgets[0].Rect, top)
	}

	form, tail, err := xfa.DisplayCopy(bytes.NewReader(doc), int64(len(doc)))
	if err != nil || form == nil || tail == nil {
		t.Fatalf("display copy: %v", err)
	}
	drawn := append(bytes.Clone(doc), tail...)
	rdr, err := pdf.NewReader(bytes.NewReader(drawn), int64(len(drawn)))
	if err != nil {
		t.Fatal(err)
	}
	if n := rdr.NumPage(); n != 3 {
		t.Fatalf("the copy has %d pages", n)
	}
	for page, want := range map[int][]string{1: {"FIRST PAGE HEADER", "Item 1", "Item 8"}, 2: {"Item 9", "Item 12"}} {
		text := testutil.PageTextOf(t, drawn, page)
		for _, w := range want {
			if !strings.Contains(text, strings.ReplaceAll(w, " ", "")) { // words are drawn one by one
				t.Errorf("page %d does not show %q: %q", page, w, text)
			}
		}
	}
	if text := testutil.PageTextOf(t, drawn, 2) + testutil.PageTextOf(t, drawn, 3); strings.Contains(text, "HEADER") || strings.Contains(text, "Item 8") {
		t.Errorf("pages 2 and 3 show %q", text)
	}
	if again := xfa.Detect(rdr); again == nil || again.Problem() != "" {
		t.Errorf("the drawn copy: %v", again)
	}
}

// A short list leaves the items on the first page; the signature section
// still breaks to a page of its own.
func TestFlowingBreak(t *testing.T) {
	f := detect(t, testutil.XFAPagesFormPDF(2))
	if n := f.Pages(); n != 2 || f.Problem() != "" {
		t.Fatalf("%d pages (%s), want 2", n, f.Problem())
	}
	if sf := f.SignatureFields(); len(sf) != 1 || sf[0].Page != 2 {
		t.Errorf("signature fields %+v", sf)
	}
}

// Left-to-right rows wrap when a child no longer fits; right-to-left rows
// start at the right.
func TestRowLayouts(t *testing.T) {
	const wide = 197 / 25.4 * 72 // the subform's width
	for _, tc := range []struct {
		layout string
		x      [3]float64 // left edges of the three fields, in points from the content area
		row    [3]int     // the row each field is on
	}{
		{"lr-tb", [3]float64{0, 200, 0}, [3]int{0, 0, 1}},
		{"rl-tb", [3]float64{wide - 200, wide - 400, wide - 200}, [3]int{0, 0, 1}},
	} {
		template := strings.Replace(testutil.XFATemplate, `<subform h="100mm" name="CA" w="197mm" y="150mm">`, `<subform name="CA" w="197mm" y="150mm" layout="`+tc.layout+`">`, 1)
		template = strings.Replace(template, `<field h="6.35mm" name="NUMBER" w="190mm">`, `<field h="20pt" name="A" w="200pt"><ui><textEdit/></ui></field><field h="20pt" name="B" w="200pt"><ui><textEdit/></ui></field><field h="20pt" name="C" w="200pt"><ui><textEdit/></ui></field><field h="6.35mm" name="NUMBER" w="190mm">`, 1)
		template = strings.Replace(template, `<field h="19.05mm" name="Signature" w="76.2mm" x="117.475mm" y="60mm">`, `<field h="19.05mm" name="Signature" w="76.2mm" presence="hidden">`, 1)
		f := detect(t, testutil.XFAFormPDFWith(template, ""))
		if p := f.Problem(); p != "" {
			t.Fatalf("%s: %s", tc.layout, p)
		}
		d, err := f.Data(false)
		if err != nil {
			t.Fatal(err)
		}
		left, top := 18.0, 841.89-18-150/25.4*72
		for i, name := range []string{"A", "B", "C"} {
			fl, ok := d.Field("form1[0].body[0].CA[0]." + name + "[0]")
			if !ok || len(fl.Widgets) != 1 {
				t.Fatalf("%s: no field %s", tc.layout, name)
			}
			r := fl.Widgets[0].Rect
			if math.Abs(r[0]-left-tc.x[i]) > 0.1 || math.Abs(r[3]-(top-20*float64(tc.row[i]))) > 0.1 {
				t.Errorf("%s: %s at %v, want x %v, row %d", tc.layout, name, r, left+tc.x[i], tc.row[i])
			}
		}
	}
}

// Text in a typeface that is installed is drawn in it, embedded (only the
// glyphs used); Myriad Pro's stays in Helvetica.
func TestEmbeddedTypeface(t *testing.T) {
	template := strings.Replace(testutil.XFATemplate, `<font size="16pt" typeface="Myriad Pro" weight="bold"/>`, `<font size="16pt" typeface="Times New Roman" weight="bold"/>`, 1)
	doc := testutil.XFAFormPDFWith(template, "")
	_, tail, err := xfa.DisplayCopy(bytes.NewReader(doc), int64(len(doc)))
	if err != nil || tail == nil {
		t.Fatalf("display copy: %v", err)
	}
	drawn := append(bytes.Clone(doc), tail...)
	if dir := os.Getenv("XFA_RENDER_OUT"); dir != "" {
		os.WriteFile(filepath.Join(dir, "typeface.pdf"), drawn, 0o600)
	}
	rdr, err := pdf.NewReader(bytes.NewReader(drawn), int64(len(drawn)))
	if err != nil {
		t.Fatal(err)
	}
	res := rdr.Page(1).Resources().Key("Font")
	var embedded, helvetica bool
	for _, name := range res.Keys() {
		f := res.Key(name)
		switch base := f.Key("BaseFont").Name(); {
		case strings.HasSuffix(base, "+TimesNewRomanPS-BoldMT"):
			embedded = f.Key("DescendantFonts").Index(0).Key("FontDescriptor").Key("FontFile2").Kind() == pdf.Stream
		case base == "Helvetica" || base == "Helvetica-Bold":
			helvetica = true
		}
	}
	if !embedded && xfaFontInstalled("Times New Roman") {
		t.Errorf("Times New Roman Bold is not embedded: %v", res)
	}
	if !helvetica {
		t.Error("the Myriad Pro text is not in Helvetica")
	}
}

func xfaFontInstalled(family string) bool { return fonts.Lookup(family) != nil }
