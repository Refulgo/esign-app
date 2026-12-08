package services

import (
	"path/filepath"
	"testing"

	"github.com/Refulgo/esign-app/internal/testutil"
)

func TestCompress(t *testing.T) {
	e := newEnv(t)
	docs := &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}
	s := &CompressService{Docs: e.reg, Documents: docs}
	src := e.open(t, testutil.BlankPDF(), false)
	out := filepath.Join(t.TempDir(), "doc.compressed.pdf")

	res := s.Compress(CompressRequest{DocID: src.ID, OutPath: out, Method: MethodImages, Preset: "medium"})
	if res.Error != nil || res.Doc == nil || res.Before == 0 || res.After == 0 {
		t.Fatalf("compress: %+v %+v", res, res.Error)
	}
	if res := s.Compress(CompressRequest{DocID: src.ID, OutPath: filepath.Join(t.TempDir(), "x.pdf"), Method: MethodQuartz, Filter: "/tmp/evil.qfilter"}); res.Error == nil {
		t.Fatal("a filter not listed was applied")
	}

	signed := e.open(t, e.pki.Sign(t, testutil.BlankPDF(), testutil.SignOptions{}), false)
	if res := s.Compress(CompressRequest{DocID: signed.ID, OutPath: filepath.Join(t.TempDir(), "s.pdf"), Method: MethodImages, Preset: "medium"}); res.Error == nil || res.Error.Code != "refused" {
		t.Fatalf("signed: %+v", res.Error)
	}
}
