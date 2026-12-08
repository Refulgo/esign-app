package pages

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// Source is a document pages are taken from.
type Source struct {
	R    io.ReaderAt
	Size int64
	// Name, when set, is a bookmark for the source's first page holding
	// its own bookmarks (merging files, as Acrobat does).
	Name string
}

// PageRef is one page of the new document: page Page (from 0) of source
// Src, turned clockwise by Rotate degrees (a multiple of 90) more than it
// is shown now.
type PageRef struct {
	Src    int `json:"src"`
	Page   int `json:"page"`
	Rotate int `json:"rotate"`
}

// maxDepth bounds the nesting of direct values, and page tree walks.
const maxDepth = 64

// Assemble writes a new document (not an update: nothing of the sources'
// earlier revisions is kept) made of pages, in order. Everything the pages
// use is copied, streams byte for byte. The catalog (outlines, names,
// metadata, viewer preferences…) and document information come from the
// first source; bookmarks and form fields from every source, those to or
// on pages left out dropped. References to pages left out (link
// destinations) become null.
//
// The result keeps the first source's encryption (same passwords and
// permissions), unless opt says otherwise.
func Assemble(srcs []Source, pages []PageRef, opt Options) ([]byte, error) {
	docs, err := openSources(srcs, false)
	if err != nil {
		return nil, err
	}
	return assembleWith(docs, pages, opt)
}

// Rewrite writes every page of src anew, with the options options
// returns for the source, read (rdr) with its encryption (nil when it has
// none). Signed documents
// and dynamic XFA forms are refused (CheckRewrite).
func Rewrite(src Source, options func(rdr *pdf.Reader, crypt *pdfcrypt.Handler) (Options, error)) ([]byte, error) {
	docs, err := openSources([]Source{src}, false)
	if err != nil {
		return nil, err
	}
	d := docs[0]
	if err := CheckRewrite(d.rdr, pdfsig.ReadWith(d.rdr, src.R, src.Size)); err != nil {
		return nil, err
	}
	opt, err := options(d.rdr, d.crypt)
	if err != nil {
		return nil, err
	}
	return assembleWith(docs, allPages(len(d.pages)), opt)
}

// allPages lists n pages of the first source, in order.
func allPages(n int) []PageRef {
	all := make([]PageRef, n)
	for i := range all {
		all[i].Page = i
	}
	return all
}

// Options says how an assembled document is encrypted.
type Options struct {
	// Protect encrypts it with new protection; nil keeps the first
	// source's (or none).
	Protect *pdfcrypt.Handler
	// Plain writes it unencrypted.
	Plain bool
	// Stream, when set, may rewrite each stream as it is copied (Compress):
	// given the stream and its data as stored (decrypted), it returns new
	// data and the dictionary entries that change (raw PDF values; "" removes
	// one), or nil data to copy the stream as it is.
	Stream func(v pdf.Value, data []byte) (repl map[string]string, out []byte, err error)
	// Flatten lists widgets of the first source drawn into their pages'
	// content (their normal appearance, as viewers place it) and dropped,
	// with the fields left without widgets (Unsign).
	Flatten map[pdf.Ptr]bool
}

// openSources reads the sources (with the passwords the user gave),
// refusing those Check refuses when check is set (else only those whose
// encryption cannot be reproduced).
func openSources(srcs []Source, check bool) ([]*source, error) {
	var out []*source
	for i, s := range srcs {
		rdr, crypt, err := Open(s.R, s.Size)
		var r *Refusal
		if errors.As(err, &r) {
			return nil, err
		}
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", i+1, err)
		}
		if check {
			if err := CheckWith(rdr, s.R, s.Size); err != nil {
				return nil, err
			}
		}
		src := &source{rdr: rdr, crypt: crypt, r: s.R, name: s.Name, pages: pdfsig.Pages(rdr), pageIdx: map[pdf.Ptr]int{}}
		for j, p := range src.pages {
			src.pageIdx[p.GetPtr()] = j
		}
		out = append(out, src)
	}
	return out, nil
}

// assemble is Assemble on sources already open, keeping the first one's
// encryption; they can be used again.
func assemble(srcs []*source, pages []PageRef) ([]byte, error) {
	return assembleWith(srcs, pages, Options{})
}

func assembleWith(srcs []*source, pages []PageRef, opt Options) ([]byte, error) {
	if len(srcs) == 0 || len(pages) == 0 {
		return nil, errors.New("no pages")
	}
	for _, p := range pages {
		if p.Src < 0 || p.Src >= len(srcs) || p.Page < 0 || p.Page >= len(srcs[p.Src].pages) {
			return nil, fmt.Errorf("page %d of document %d does not exist", p.Page+1, p.Src+1)
		}
		if p.Rotate%90 != 0 {
			return nil, fmt.Errorf("rotation %d is not a multiple of 90", p.Rotate)
		}
	}
	for _, s := range srcs {
		s.objs, s.newPage, s.keep, s.rename, s.flatten = map[pdf.Ptr]int{}, map[int]int{}, nil, nil, nil
	}
	srcs[0].flatten = opt.Flatten
	a := &assembler{srcs: srcs, protect: opt.Protect, rewrite: opt.Stream}
	if opt.Plain {
		a.protect = nil
	} else if a.protect == nil {
		a.protect = srcs[0].crypt
		// Kept protection is the first source's: pages of another
		// protected document would leave theirs behind. (New protection or
		// none is chosen by Protect, with the permissions password.)
		for _, p := range pages {
			if c := srcs[p.Src].crypt; c != nil && (a.protect == nil || c.Dict() != a.protect.Dict()) {
				return nil, ErrProtectedSource
			}
		}
	}
	return a.assemble(pages)
}

type source struct {
	rdr     *pdf.Reader
	crypt   *pdfcrypt.Handler // its encryption, nil when it has none
	r       io.ReaderAt
	name    string
	marks   []*srcMark           // its bookmarks, once read
	dests   map[string]pdf.Value // its named destinations, once read
	pages   []pdf.Value
	pageIdx map[pdf.Ptr]int // page object → index
	// The state of one assembly:
	newPage map[int]int     // index → its first copy
	first   int             // its page first in the new document
	objs    map[pdf.Ptr]int // copied objects
	// keep holds the form fields and widgets kept (nil: no form);
	// rename gives top-level fields a new name where it collides.
	keep   map[pdf.Ptr]bool
	rename map[pdf.Ptr]string
	// flatten holds the widgets drawn into their pages (Options.Flatten).
	flatten map[pdf.Ptr]bool
}

type job struct {
	src *source
	v   pdf.Value
	n   int
}

type assembler struct {
	doc     pdfwrite.Document
	srcs    []*source
	root    int // the new page tree
	queue   []job
	protect *pdfcrypt.Handler // the new document's encryption, or nil
	rewrite func(v pdf.Value, data []byte) (map[string]string, []byte, error)
	sigLeft bool   // a signature field is kept
	qRef    string // the shared "q" content stream, once written
}

func (a *assembler) assemble(pages []PageRef) ([]byte, error) {
	cat := a.doc.Reserve()
	a.root = a.doc.Reserve()
	// Number the pages first: references to them resolve to these.
	nums := make([]int, len(pages))
	for i, p := range pages {
		nums[i] = a.doc.Reserve()
		src := a.srcs[p.Src]
		if len(src.newPage) == 0 {
			src.first = nums[i]
		}
		if _, ok := src.newPage[p.Page]; !ok {
			src.newPage[p.Page] = nums[i]
		}
	}
	a.markFields()
	kids := make([]string, len(pages))
	for i, p := range pages {
		src := a.srcs[p.Src]
		dup := src.newPage[p.Page] != nums[i]
		body, err := a.page(src, src.pages[p.Page], p.Rotate, dup, nums[i])
		if err != nil {
			return nil, err
		}
		a.doc.Set(nums[i], body)
		kids[i] = pdfwrite.ObjRef(nums[i])
	}
	a.doc.Set(a.root, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)))

	catalog, err := a.catalog(pages)
	if err != nil {
		return nil, err
	}
	a.doc.Set(cat, catalog)
	trailer := ""
	first := a.srcs[0]
	if info := first.rdr.Trailer().Key("Info"); info.Kind() == pdf.Dict {
		s, err := a.value(first, info, pdf.Ptr{}, 1)
		if err != nil {
			return nil, err
		}
		trailer += " /Info " + s
	}
	id := make([]byte, 16)
	rand.Read(id)
	id0 := id
	if a.protect != nil && a.protect.ID0() != nil {
		id0 = a.protect.ID0() // the key depends on it
	}
	trailer += fmt.Sprintf(" /ID [<%s> <%s>]", hex.EncodeToString(id0), hex.EncodeToString(id))
	if err := a.drain(); err != nil {
		return nil, err
	}
	if a.protect != nil {
		return a.doc.Encrypted(cat, trailer, a.protect)
	}
	return a.doc.Bytes(cat, trailer), nil
}

// drain writes the objects queued while writing others.
func (a *assembler) drain() error {
	for len(a.queue) > 0 {
		j := a.queue[0]
		a.queue = a.queue[1:]
		body, err := a.object(j.src, j.v)
		if err != nil {
			return err
		}
		a.doc.Set(j.n, body)
	}
	return nil
}

// identity reports whether pages are the first source's, in order: the
// structure tree and page labels still describe them.
func (a *assembler) identity(pages []PageRef) bool {
	if len(pages) != len(a.srcs[0].pages) {
		return false
	}
	for i, p := range pages {
		if p.Src != 0 || p.Page != i {
			return false
		}
	}
	return true
}

// catalog writes the first source's catalog with the new page tree and a
// rebuilt form.
func (a *assembler) catalog(pages []PageRef) (string, error) {
	first := a.srcs[0]
	root := first.rdr.Trailer().Key("Root")
	skip := map[string]bool{"Pages": true, "Outlines": true, "AcroForm": true, "Perms": true, "DSS": true, "Extensions": true, "NeedsRendering": true}
	if !a.identity(pages) {
		for _, k := range []string{"StructTreeRoot", "MarkInfo", "PageLabels"} {
			skip[k] = true
		}
	}
	var b strings.Builder
	b.WriteString("<< /Type /Catalog /Pages " + pdfwrite.ObjRef(a.root))
	for _, k := range root.Keys() {
		if skip[k] || k == "Type" {
			continue
		}
		s, err := a.value(first, root.Key(k), root.GetPtr(), 1)
		if err != nil {
			return "", err
		}
		b.WriteString(" " + pdfwrite.Name(k) + " " + s)
	}
	if a.protect != nil && a.protect.V == 5 {
		// AES-256 (Acrobat X's extension of PDF 1.7).
		b.WriteString(" /Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >>")
	}
	outline, err := a.outline()
	if err != nil {
		return "", err
	}
	if outline != "" {
		b.WriteString(" /Outlines " + outline)
	}
	form, err := a.form()
	if err != nil {
		return "", err
	}
	if form != "" {
		b.WriteString(" /AcroForm " + form)
	}
	b.WriteString(" >>")
	return b.String(), nil
}

// markFields decides which form fields are kept: those with a widget on a
// kept page (the first copy of it). Top-level names already used by an
// earlier source are renamed, so the fields do not share a value.
func (a *assembler) markFields() {
	names := map[string]bool{}
	for _, src := range a.srcs {
		fields := src.rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields")
		if fields.Kind() != pdf.Array {
			continue
		}
		src.keep, src.rename = map[pdf.Ptr]bool{}, map[pdf.Ptr]string{}
		var mark func(f pdf.Value, ft string, depth int) bool
		mark = func(f pdf.Value, ft string, depth int) bool {
			if f.Kind() != pdf.Dict || depth > maxDepth {
				return false
			}
			if t := f.Key("FT").Name(); t != "" {
				ft = t
			}
			kept := false
			if (f.Key("Subtype").Name() == "Widget" || f.Key("Rect").Kind() == pdf.Array) && !src.flatten[f.GetPtr()] {
				if i, ok := a.widgetPage(src, f); ok {
					_, kept = src.newPage[i]
				}
			}
			kids := f.Key("Kids")
			for i := 0; i < kids.Len(); i++ {
				if mark(kids.Index(i), ft, depth+1) {
					kept = true
				}
			}
			if kept && f.GetPtr().GetID() != 0 {
				src.keep[f.GetPtr()] = true
				if ft == "Sig" {
					a.sigLeft = true
				}
			}
			return kept
		}
		used := map[string]bool{}
		for i := 0; i < fields.Len(); i++ {
			f := fields.Index(i)
			if !mark(f, "", 0) {
				continue
			}
			name := f.Key("T").Text()
			if name != "" && names[name] {
				n := 2
				for names[name+"_"+strconv.Itoa(n)] || used[name+"_"+strconv.Itoa(n)] {
					n++
				}
				src.rename[f.GetPtr()] = name + "_" + strconv.Itoa(n)
				name += "_" + strconv.Itoa(n)
			}
			used[name] = true
		}
		for n := range used {
			names[n] = true
		}
	}
}

// widgetPage finds the page a widget is on: its /P, else the page whose
// /Annots lists it.
func (a *assembler) widgetPage(src *source, w pdf.Value) (int, bool) {
	if i, ok := src.pageIdx[w.Key("P").GetPtr()]; ok && w.Key("P").Kind() == pdf.Dict {
		return i, true
	}
	ptr := w.GetPtr()
	if ptr.GetID() == 0 {
		return 0, false
	}
	for i, p := range src.pages {
		annots := p.Key("Annots")
		for j := 0; j < annots.Len(); j++ {
			if annots.Index(j).GetPtr() == ptr {
				return i, true
			}
		}
	}
	return 0, false
}

// form writes the new /AcroForm: the first source's (or the first that has
// one) with the kept fields of every source, and their resources merged.
func (a *assembler) form() (string, error) {
	var base *source
	var fields []string
	fonts := map[string]string{}
	var fontOrder []string
	for _, src := range a.srcs {
		form := src.rdr.Trailer().Key("Root").Key("AcroForm")
		if form.Kind() != pdf.Dict {
			continue
		}
		list := form.Key("Fields")
		kept := 0
		for i := 0; i < list.Len(); i++ {
			f := list.Index(i)
			if !src.keep[f.GetPtr()] {
				continue
			}
			s, err := a.ref(src, f)
			if err != nil {
				return "", err
			}
			fields = append(fields, s)
			kept++
		}
		if base == nil && (kept > 0 || src == a.srcs[0]) {
			base = src
		}
		if kept == 0 {
			continue
		}
		f := form.Key("DR").Key("Font")
		for _, k := range f.Keys() {
			if _, ok := fonts[k]; ok {
				continue
			}
			s, err := a.value(src, f.Key(k), f.GetPtr(), 1)
			if err != nil {
				return "", err
			}
			fonts[k] = s
			fontOrder = append(fontOrder, k)
		}
	}
	if base == nil || len(fields) == 0 {
		return "", nil
	}
	form := base.rdr.Trailer().Key("Root").Key("AcroForm")
	var b strings.Builder
	b.WriteString("<< /Fields [" + strings.Join(fields, " ") + "]")
	for _, k := range form.Keys() {
		// An XFA form describes the pages it had.
		if k == "Fields" || k == "XFA" {
			continue
		}
		// Signature fields drawn into the pages leave none to sign.
		if k == "SigFlags" && len(base.flatten) > 0 && !a.sigLeft {
			continue
		}
		if k == "DR" {
			dr := form.Key("DR")
			b.WriteString(" /DR <<")
			for _, dk := range dr.Keys() {
				if dk == "Font" {
					continue
				}
				s, err := a.value(base, dr.Key(dk), dr.GetPtr(), 2)
				if err != nil {
					return "", err
				}
				b.WriteString(" " + pdfwrite.Name(dk) + " " + s)
			}
			if len(fonts) > 0 {
				b.WriteString(" /Font <<")
				for _, k := range fontOrder {
					b.WriteString(" " + pdfwrite.Name(k) + " " + fonts[k])
				}
				b.WriteString(" >>")
			}
			b.WriteString(" >>")
			continue
		}
		s, err := a.value(base, form.Key(k), form.GetPtr(), 1)
		if err != nil {
			return "", err
		}
		b.WriteString(" " + pdfwrite.Name(k) + " " + s)
	}
	b.WriteString(" >>")
	return b.String(), nil
}

// page writes page dictionary p as page n of the new document, with the
// attributes it inherited made its own and turned by rotate more. A
// duplicate (a page used again) gets copies of its annotations, without
// its form widgets.
func (a *assembler) page(src *source, p pdf.Value, rotate int, dup bool, n int) (string, error) {
	var b strings.Builder
	b.WriteString("<< /Type /Page /Parent " + pdfwrite.ObjRef(a.root))
	own := map[string]bool{"Type": true, "Parent": true, "Rotate": true, "Annots": true, "Thumb": true, "B": true}
	flat, err := a.flatPage(src, p, dup)
	if err != nil {
		return "", err
	}
	if flat != nil {
		s, err := a.flatEntries(src, p, flat)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
		own["Contents"], own["Resources"] = true, true
	}
	for _, k := range []string{"Resources", "MediaBox", "CropBox"} {
		if own[k] {
			continue
		}
		own[k] = true
		v, holder := pdfsig.Inherited(p, k)
		if v.IsNull() {
			if k == "Resources" {
				b.WriteString(" /Resources << >>")
			}
			if k == "MediaBox" {
				b.WriteString(" /MediaBox [0 0 612 792]")
			}
			continue
		}
		s, err := a.value(src, v, holder.GetPtr(), 1)
		if err != nil {
			return "", err
		}
		b.WriteString(" /" + k + " " + s)
	}
	if deg := ((pdfsig.PageRotate(p)+rotate)%360 + 360) % 360; deg != 0 {
		fmt.Fprintf(&b, " /Rotate %d", deg)
	}
	for _, k := range p.Keys() {
		if own[k] {
			continue
		}
		s, err := a.value(src, p.Key(k), p.GetPtr(), 1)
		if err != nil {
			return "", err
		}
		b.WriteString(" " + pdfwrite.Name(k) + " " + s)
	}
	annots := p.Key("Annots")
	var refs []string
	for i := 0; i < annots.Len(); i++ {
		an := annots.Index(i)
		if an.Kind() != pdf.Dict {
			continue
		}
		widget := an.Key("Subtype").Name() == "Widget"
		if src.flatten[an.GetPtr()] {
			continue // drawn into the page
		}
		if widget && src.keep != nil && an.GetPtr().GetID() != 0 && !src.keep[an.GetPtr()] {
			continue // a widget of a field no longer listed
		}
		if dup {
			if widget || an.Key("Subtype").Name() == "Popup" {
				continue
			}
			s, err := a.annotCopy(src, an, n)
			if err != nil {
				return "", err
			}
			refs = append(refs, s)
			continue
		}
		s, err := a.value(src, an, annots.GetPtr(), 1)
		if err != nil {
			return "", err
		}
		refs = append(refs, s)
	}
	if len(refs) > 0 {
		b.WriteString(" /Annots [" + strings.Join(refs, " ") + "]")
	}
	b.WriteString(" >>")
	return b.String(), nil
}

// annotCopy writes a new copy of annotation an, on page n, without its
// popup.
func (a *assembler) annotCopy(src *source, an pdf.Value, n int) (string, error) {
	var b strings.Builder
	b.WriteString("<<")
	for _, k := range an.Keys() {
		switch k {
		case "Popup", "IRT", "Parent":
			continue
		case "P":
			b.WriteString(" /P " + pdfwrite.ObjRef(n))
			continue
		}
		s, err := a.value(src, an.Key(k), an.GetPtr(), 1)
		if err != nil {
			return "", err
		}
		b.WriteString(" " + pdfwrite.Name(k) + " " + s)
	}
	b.WriteString(" >>")
	return pdfwrite.ObjRef(a.doc.Add(b.String())), nil
}

// ref returns the new reference for indirect object v of src, copying it
// (later, in drain) the first time. Pages map to their copy, or null when
// left out; page tree nodes map to the new page tree.
func (a *assembler) ref(src *source, v pdf.Value) (string, error) {
	ptr := v.GetPtr()
	if i, ok := src.pageIdx[ptr]; ok {
		if n, ok := src.newPage[i]; ok {
			return pdfwrite.ObjRef(n), nil
		}
		return "null", nil
	}
	if n, ok := src.objs[ptr]; ok {
		return pdfwrite.ObjRef(n), nil
	}
	switch {
	case v.Kind() == pdf.Null:
		return "null", nil
	case v.Kind() == pdf.Dict && (v.Key("Type").Name() == "Pages" || v.Key("Type").Name() == "Page"):
		// A page tree node, or a page not in the tree.
		if v.Key("Type").Name() == "Pages" {
			return pdfwrite.ObjRef(a.root), nil
		}
		return "null", nil
	case src.keep != nil && isField(v) && !src.keep[ptr]:
		// A field or widget left out (a /Parent of one kept is kept).
		return "null", nil
	}
	n := a.doc.Reserve()
	src.objs[ptr] = n
	a.queue = append(a.queue, job{src, v, n})
	return pdfwrite.ObjRef(n), nil
}

// isField reports whether v is a form field or widget dictionary.
func isField(v pdf.Value) bool {
	if v.Kind() != pdf.Dict {
		return false
	}
	return v.Key("Subtype").Name() == "Widget" || !v.Key("FT").IsNull() || (!v.Key("T").IsNull() && (!v.Key("Kids").IsNull() || !v.Key("Parent").IsNull()))
}

// object writes the body of indirect object v.
func (a *assembler) object(src *source, v pdf.Value) (string, error) {
	if v.Kind() == pdf.Stream {
		return a.stream(src, v)
	}
	return a.direct(src, v, v.GetPtr(), 0)
}

// value writes v, found in object parent: a reference when v is an object
// of its own.
func (a *assembler) value(src *source, v pdf.Value, parent pdf.Ptr, depth int) (string, error) {
	if ptr := v.GetPtr(); ptr.GetID() != 0 && ptr != parent {
		return a.ref(src, v)
	}
	return a.direct(src, v, parent, depth)
}

func (a *assembler) direct(src *source, v pdf.Value, parent pdf.Ptr, depth int) (string, error) {
	if depth > maxDepth {
		return "", errors.New("value nested too deeply")
	}
	switch v.Kind() {
	case pdf.Null:
		return "null", nil
	case pdf.Bool:
		return strconv.FormatBool(v.Bool()), nil
	case pdf.Integer:
		return strconv.FormatInt(v.Int64(), 10), nil
	case pdf.Real:
		return strconv.FormatFloat(v.Float64(), 'f', -1, 64), nil
	case pdf.String:
		return "<" + hex.EncodeToString([]byte(v.RawString())) + ">", nil
	case pdf.Name:
		return pdfwrite.Name(v.Name()), nil
	case pdf.Array:
		parts := make([]string, 0, v.Len())
		for i := 0; i < v.Len(); i++ {
			s, err := a.value(src, v.Index(i), parent, depth+1)
			if err != nil {
				return "", err
			}
			parts = append(parts, s)
		}
		return "[" + strings.Join(parts, " ") + "]", nil
	case pdf.Dict:
		var b strings.Builder
		b.WriteString("<<")
		rename, renamed := src.rename[v.GetPtr()]
		renamed = renamed && v.GetPtr() == parent
		for _, k := range v.Keys() {
			child := v.Key(k)
			if k == "Kids" && src.keep != nil && isField(v) && child.Kind() == pdf.Array {
				kids, err := a.kids(src, child, parent, depth)
				if err != nil {
					return "", err
				}
				b.WriteString(" /Kids " + kids)
				continue
			}
			if k == "T" && renamed {
				b.WriteString(" /T " + pdfwrite.Text(rename))
				continue
			}
			s, err := a.value(src, child, parent, depth+1)
			if err != nil {
				return "", err
			}
			b.WriteString(" " + pdfwrite.Name(k) + " " + s)
		}
		b.WriteString(" >>")
		return b.String(), nil
	}
	return "", fmt.Errorf("cannot copy a %v", v.Kind())
}

// kids writes a field's /Kids with the kept ones only.
func (a *assembler) kids(src *source, kids pdf.Value, parent pdf.Ptr, depth int) (string, error) {
	var parts []string
	for i := 0; i < kids.Len(); i++ {
		k := kids.Index(i)
		if k.GetPtr().GetID() != 0 && !src.keep[k.GetPtr()] {
			continue
		}
		s, err := a.value(src, k, parent, depth+1)
		if err != nil {
			return "", err
		}
		parts = append(parts, s)
	}
	return "[" + strings.Join(parts, " ") + "]", nil
}

// stream writes stream v with its data as stored (still encoded),
// decrypted when its source is encrypted (the new document encrypts it
// with its own key).
func (a *assembler) stream(src *source, v pdf.Value) (string, error) {
	data, err := rawData(src.r, v)
	if err != nil {
		return "", err
	}
	if src.crypt != nil {
		if hasCrypt(v.Key("Filter")) {
			return "", ErrEncrypted // a crypt filter of its own: not reproduced
		}
		if v.Key("Type").Name() != "Metadata" || src.crypt.EncryptsMetadata() {
			p := v.GetPtr()
			if data, err = src.crypt.Decrypt(int(p.GetID()), int(p.GetGen()), data); err != nil {
				return "", fmt.Errorf("decrypting a stream: %w", err)
			}
		}
	}
	var repl map[string]string
	if a.rewrite != nil {
		r, out, err := a.rewrite(v, data)
		if err != nil {
			return "", err
		}
		if out != nil {
			repl, data = r, out
		}
	}
	var b strings.Builder
	b.WriteString("<<")
	for _, k := range v.Keys() {
		if k == "Length" {
			continue
		}
		if r, ok := repl[k]; ok {
			if r != "" {
				b.WriteString(" " + pdfwrite.Name(k) + " " + r)
			}
			continue
		}
		s, err := a.value(src, v.Key(k), v.GetPtr(), 1)
		if err != nil {
			return "", err
		}
		b.WriteString(" " + pdfwrite.Name(k) + " " + s)
	}
	for _, k := range slices.Sorted(maps.Keys(repl)) {
		if r := repl[k]; r != "" && v.Key(k).IsNull() {
			b.WriteString(" " + pdfwrite.Name(k) + " " + r)
		}
	}
	fmt.Fprintf(&b, " /Length %d >>\nstream\n", len(data))
	b.Write(data)
	b.WriteString("\nendstream")
	return b.String(), nil
}

// hasCrypt reports whether a stream's /Filter names the Crypt filter.
func hasCrypt(f pdf.Value) bool {
	if f.Kind() == pdf.Name {
		return f.Name() == "Crypt"
	}
	for i := 0; i < f.Len(); i++ {
		if f.Index(i).Name() == "Crypt" {
			return true
		}
	}
	return false
}

// maxStream bounds one stream's data.
const maxStream = 512 << 20

// rawData reads stream v's data as stored in the file, before any filter.
// The reader does not expose it: its offset is read from the value's
// unexported object (checked by TestRawData, should the library change).
func rawData(r io.ReaderAt, v pdf.Value) ([]byte, error) {
	off, ok := streamOffset(v)
	if !ok {
		return nil, errors.New("stream data not found")
	}
	n := v.Key("Length").Int64()
	if n < 0 || n > maxStream {
		return nil, fmt.Errorf("stream length %d", n)
	}
	data := make([]byte, n)
	if _, err := r.ReadAt(data, off); err != nil && !(errors.Is(err, io.EOF) && n == 0) {
		return nil, fmt.Errorf("reading stream: %w", err)
	}
	return data, nil
}

func streamOffset(v pdf.Value) (int64, bool) {
	obj := reflect.ValueOf(v).FieldByName("obj")
	if !obj.IsValid() || obj.Kind() != reflect.Struct {
		return 0, false
	}
	off := obj.FieldByName("StreamOffset")
	if !off.IsValid() || off.Kind() != reflect.Int64 {
		return 0, false
	}
	return off.Int(), off.Int() > 0
}
