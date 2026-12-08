package xfa_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// A template nested deeper than the layout follows is unsupported, not
// walked to the end (a crafted one must not exhaust the stack).
func TestDeepTemplate(t *testing.T) {
	const depth = 1000
	nested := strings.Repeat(`<subform name="s">`, depth) + strings.Repeat(`</subform>`, depth)
	template := strings.Replace(testutil.XFATemplate, `<subform h="100mm" name="User"`, nested+`<subform h="100mm" name="User"`, 1)
	doc := testutil.XFAFormPDFWith(template, "")
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	f := xfa.Detect(rdr)
	if f == nil || !f.Dynamic {
		t.Fatalf("form %+v", f)
	}
	if p := f.Problem(); !strings.Contains(p, "nested") {
		t.Fatalf("problem %q", p)
	}
}
