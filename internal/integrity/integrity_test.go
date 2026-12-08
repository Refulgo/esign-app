package integrity

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/testutil"
)

func check(t *testing.T, doc []byte) []Result {
	t.Helper()
	fields, err := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	var out []Result
	for _, f := range fields {
		if f.Signed {
			out = append(out, Check(f.Value, bytes.NewReader(doc), int64(len(doc))))
		}
	}
	return out
}

func one(t *testing.T, doc []byte) Result {
	t.Helper()
	rs := check(t, doc)
	if len(rs) != 1 {
		t.Fatalf("%d signatures", len(rs))
	}
	return rs[0]
}

func TestFixtures(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	if r := one(t, doc); r.Kind != OK || r.Signer == nil || r.TSKind != TSNone {
		t.Fatalf("valid: %+v", r)
	}
	if r := one(t, testutil.Tamper(t, doc)); r.Kind != Digest {
		t.Fatalf("tampered: %s %s", r.Kind, r.Detail)
	}

	// Flip a hex digit of the signature value inside /Contents.
	r := one(t, doc)
	sig := []byte(hex.EncodeToString(r.CMS.Signers[0].EncryptedDigest))
	i := bytes.Index(bytes.ToLower(doc), sig)
	if i < 0 {
		t.Fatal("signature value not found")
	}
	broken := bytes.Clone(doc)
	if broken[i+4] == '0' {
		broken[i+4] = '1'
	} else {
		broken[i+4] = '0'
	}
	if r := one(t, broken); r.Kind != Signature {
		t.Fatalf("corrupt signature value: %s %s", r.Kind, r.Detail)
	}

	// Shift the byte range so the gap no longer holds /Contents exactly.
	j := bytes.Index(doc, []byte("/ByteRange"))
	k := bytes.IndexByte(doc[j:], ']') + j
	fields := bytes.Fields(doc[bytes.IndexByte(doc[j:], '[')+j+1 : k])
	shifted := bytes.Clone(doc)
	old := []byte(" " + string(fields[1]) + " ")
	repl := []byte(" " + string(fields[1][:len(fields[1])-1]) + string(fields[1][len(fields[1])-1]-1) + " ")
	if len(old) == len(repl) {
		copy(shifted[bytes.Index(shifted[j:], old)+j:], repl)
		if r := one(t, shifted); r.Kind != ByteRange {
			t.Fatalf("shifted byte range: %s %s", r.Kind, r.Detail)
		}
	}
}

func TestByteRangeOverflow(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	j := bytes.Index(doc, []byte("/ByteRange"))
	start, end := bytes.IndexByte(doc[j:], '[')+j, bytes.Index(doc[j:], []byte("/Contents"))+j
	fields := bytes.Fields(doc[start+1 : bytes.IndexByte(doc[j:], ']')+j])
	// b0+b1 wraps around int64: it must not pass the bounds check.
	repl := []byte("[0 " + string(fields[1]) + " 9223372036854775807 1]")
	if len(repl) > end-start {
		t.Skip("no room in the placeholder")
	}
	crafted := bytes.Clone(doc)
	copy(crafted[start:end], append(repl, bytes.Repeat([]byte(" "), end-start-len(repl))...))
	if r := one(t, crafted); r.Kind != ByteRange {
		t.Fatalf("overflowing byte range: %s %s", r.Kind, r.Detail)
	}
}

func TestTimestamped(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{TSAURL: p.TSAServer(t).URL})
	if r := one(t, doc); r.Kind != OK || r.TSKind != TSOK || r.Timestamp == nil {
		t.Fatalf("timestamped: %+v", r)
	}
}

func TestCorpus(t *testing.T) {
	for _, name := range []string{"ONRC.pdf", "Self.pdf", "Google.pdf"} {
		doc, err := os.ReadFile(filepath.Join(testutil.RepoRoot(t), "testdata", "corpus", name))
		if err != nil {
			t.Skip("corpus not present")
		}
		for i, r := range check(t, doc) {
			if r.Kind != OK {
				t.Errorf("%s sig %d: %s %s", name, i, r.Kind, r.Detail)
			}
			wantTS := TSNone
			if name == "ONRC.pdf" {
				wantTS = TSOK
			}
			if r.TSKind != wantTS {
				t.Errorf("%s sig %d: timestamp %s", name, i, r.TSKind)
			}
		}
	}
}
