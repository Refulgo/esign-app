// Package ocr makes scanned pages searchable and selectable: it renders
// each page, recognizes its text with Apple's Vision (vision_darwin.go,
// cgo; a stub elsewhere) and adds the words as invisible text over the
// image, as an incremental update.
package ocr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"sync"

	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// ErrUnsupported is returned where Vision is not available.
var ErrUnsupported = errors.New("text recognition needs macOS")

// ErrNothing is returned when no page was given or no text was found.
var ErrNothing = &pages.Refusal{Reason: "No text was recognized on the pages chosen."}

// Page is the text recognized on a page.
type Page struct {
	// Box is the page area rendered (its crop box: x0, y0, x1, y1) and Rot
	// the clockwise turn of the view the text was read in: the page's
	// rotation as displayed, plus a turn for a scan placed sideways. Words
	// are placed in that view.
	Box   [4]float64
	Rot   int
	Lines []Line
}

// Line is a line of text, its words in reading order.
type Line struct {
	Text  string
	Words []Word
}

// Word is a word and its box, normalized to the view read (0–1, origin
// bottom left).
type Word struct {
	Text       string
	X, Y, W, H float64
}

// visionPage is recognizePage's answer.
type visionPage struct {
	Error string       `json:"error"`
	Box   [4]float64   `json:"box"`
	Rot   int          `json:"rot"`
	Lines []visionLine `json:"lines"`
}

type visionLine struct {
	Text  string       `json:"t"`
	Box   [4]float64   `json:"b"`
	Words []visionWord `json:"w"`
}

type visionWord struct {
	Text string     `json:"t"`
	Box  [4]float64 `json:"b"`
}

func (vp visionPage) page() Page {
	p := Page{Box: [4]float64{vp.Box[0], vp.Box[1], vp.Box[0] + vp.Box[2], vp.Box[1] + vp.Box[3]}, Rot: vp.Rot}
	for _, l := range vp.Lines {
		line := Line{Text: l.Text}
		for _, w := range l.Words {
			line.Words = append(line.Words, Word{w.Text, w.Box[0], w.Box[1], w.Box[2], w.Box[3]})
		}
		p.Lines = append(p.Lines, line)
	}
	return p
}

// Options choose what Run recognizes.
type Options struct {
	// Pages are the pages to recognize (from 0); nil for those without
	// text (TextlessPages), or every page with All.
	Pages []int
	All   bool
	// Langs are Vision's language codes, in order of preference; none for
	// its default.
	Langs []string
	// DPI is the rendering resolution; 300 when 0.
	DPI float64
}

// recognizer recognizes the pages of a document; Page may be called
// concurrently.
type recognizer interface {
	Page(page int, dpi float64, langs []string) (Page, error)
	Close()
}

// newRecognizer is Vision; tests replace it.
var newRecognizer = func(data []byte, passwords []string) recognizer { return NewVision(data, passwords...) }

// Run recognizes the text of the document in data and returns the update
// that adds it, and how many pages got text. progress is called after
// each page. Signed documents and XFA forms are refused, and encrypted
// ones whose permissions do not allow changing them (the update is
// encrypted as the document is).
func Run(ctx context.Context, data []byte, o Options, progress func(done, total int)) ([]byte, int, error) {
	r := bytes.NewReader(data)
	rdr, crypt, err := pages.Open(r, int64(len(data)))
	if err != nil {
		return nil, 0, err
	}
	if err := pages.CheckRecognize(rdr, pdfsig.ReadWith(rdr, r, int64(len(data)))); err != nil {
		return nil, 0, err
	}
	u, err := pdfwrite.NewUpdateWith(r, int64(len(data)), rdr, crypt)
	if err != nil {
		return nil, 0, err
	}
	all := pdfsig.Pages(rdr)
	want := o.Pages
	switch {
	case o.All:
		want = make([]int, len(all))
		for i := range want {
			want[i] = i
		}
	case want == nil:
		want = TextlessPages(rdr)
	}
	for _, p := range want {
		if p < 0 || p >= len(all) {
			return nil, 0, fmt.Errorf("page %d does not exist", p+1)
		}
	}
	if len(want) == 0 {
		return nil, 0, ErrNothing
	}
	dpi := o.DPI
	if dpi <= 0 {
		dpi = 300
	}
	results, err := recognizeAll(ctx, data, pdfread.PasswordsFor(rdr), want, dpi, o.Langs, progress)
	if err != nil {
		return nil, 0, err
	}
	l := newLayer(fontNameFor(all))
	var done []int
	for i, p := range want {
		if ops := l.content(results[i]); len(ops) > 0 {
			if err := l.addTo(u, all[p], ops); err != nil {
				return nil, 0, err
			}
			done = append(done, p)
		}
	}
	if len(done) == 0 {
		return nil, 0, ErrNothing
	}
	l.writeFont(u)
	tail, err := u.Bytes()
	return tail, len(done), err
}

// recognizeAll recognizes pages with a few workers, in order.
func recognizeAll(ctx context.Context, data []byte, passwords []string, want []int, dpi float64, langs []string, progress func(done, total int)) ([]Page, error) {
	results := make([]Page, len(want))
	errs := make([]error, len(want))
	workers := min(len(want), max(1, min(3, runtime.NumCPU()/2)))
	next, done := 0, 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	// One copy of the document serves every worker: each page is drawn
	// from its own reading of it.
	rec := newRecognizer(data, passwords)
	defer rec.Close()
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				i := next
				next++
				mu.Unlock()
				if i >= len(want) || ctx.Err() != nil {
					return
				}
				results[i], errs[i] = rec.Page(want[i], dpi, langs)
				mu.Lock()
				done++
				if progress != nil {
					progress(done, len(want))
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("page %d: %w", want[i]+1, err)
		}
	}
	return results, nil
}

// showText finds text-showing operators in a content stream.
var showText = regexp.MustCompile(`[\s)\]>](Tj|TJ|'|")(\s|$)`)

// TextlessPages lists the pages (from 0) that show no text: scanned pages,
// typically.
func TextlessPages(rdr *pdf.Reader) []int {
	var out []int
	for i, p := range pdfsig.Pages(rdr) {
		if !HasText(p) {
			out = append(out, i)
		}
	}
	return out
}

// HasText reports whether page shows text, in its content or the forms it
// draws. A stream that cannot be read counts as text, so recognition does
// not repeat what may be there.
func HasText(page pdf.Value) bool {
	seen := map[pdf.Ptr]bool{}
	var has func(contents, resources pdf.Value, depth int) bool
	has = func(contents, resources pdf.Value, depth int) bool {
		if depth > 8 {
			return false
		}
		var streams []pdf.Value
		if contents.Kind() == pdf.Array {
			for i := 0; i < contents.Len(); i++ {
				streams = append(streams, contents.Index(i))
			}
		} else {
			streams = append(streams, contents)
		}
		for _, s := range streams {
			if s.Kind() != pdf.Stream {
				continue
			}
			rc := s.Reader()
			data, err := io.ReadAll(io.LimitReader(rc, 64<<20))
			rc.Close()
			if err != nil || showText.Match(append([]byte{' '}, data...)) {
				return true
			}
		}
		xo := resources.Key("XObject")
		for _, k := range xo.Keys() {
			x := xo.Key(k)
			if x.Key("Subtype").Name() != "Form" || seen[x.GetPtr()] {
				continue
			}
			seen[x.GetPtr()] = true
			res := x.Key("Resources")
			if res.IsNull() {
				res = resources
			}
			if has(x, res, depth+1) {
				return true
			}
		}
		return false
	}
	res, _ := pdfsig.Inherited(page, "Resources")
	return has(page.Key("Contents"), res, 0)
}
