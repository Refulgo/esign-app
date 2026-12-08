// Package xfa reads the XFA form a PDF may carry (/AcroForm /XFA), the way
// Acrobat shows a dynamic XFA form: its signature fields with their SOM
// names (form1[0].body[0].SignatureField1[0]) and places, and the form
// itself drawn as a PDF page.
//
// A dynamic XFA form (/NeedsRendering true) stores only a placeholder page
// ("Please wait…"); the form exists in the XFA template, filled from its
// datasets. Acrobat lays it out when it opens it and, when it signs, writes
// the page it drew into the file and drops /NeedsRendering, so the signature
// covers what the signer saw. This package does the same for forms whose
// layout it can follow: one page, positioned content (the layout Designer
// writes for fixed forms), top-to-bottom flows of fixed-size subforms.
// Scripts are never run: values come from the data, else the template.
package xfa

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/beevik/etree"
	"github.com/digitorus/pdf"
)

// maxPacket bounds the XML read from one packet (a template with embedded
// images runs to a few megabytes).
const maxPacket = 64 << 20

// Packet is one XFA packet: its name in the /XFA array and its stream.
type Packet struct {
	Name string
	Ref  pdf.Ptr
}

// Stream is a packet of an /XFA value as read: its name and stream.
type Stream struct {
	Name   string
	Stream pdf.Value
}

// Streams lists the packets of an /XFA value in order: the array's
// name–stream pairs, or a whole XDP stream as one packet named "xdp".
func Streams(x pdf.Value) []Stream {
	if x.Kind() == pdf.Stream {
		return []Stream{{"xdp", x}}
	}
	var out []Stream
	for i := 0; i+1 < x.Len(); i += 2 {
		if s := x.Index(i + 1); s.Kind() == pdf.Stream {
			out = append(out, Stream{x.Index(i).RawString(), s})
		}
	}
	return out
}

// Form is a document's XFA form.
type Form struct {
	// Packets lists the /XFA array's streams in order; a single XDP stream
	// is one packet named "xdp".
	Packets []Packet
	// NeedsRendering is the catalog's flag: the pages hold a placeholder,
	// not the form.
	NeedsRendering bool
	// Dynamic is set for dynamic forms (laid out by the viewer), as the
	// template or the catalog says.
	Dynamic bool

	*parsed
	pages int  // the document's page count
	hasOC bool // the catalog has optional content already
	// The template and datasets packets (one XDP stream for both when
	// inXDP), read again to fill the form in (Data).
	templateStream, datasetsStream pdf.Value
	xdp                            bool
}

// parsed is a form's template and data, read and laid out once and then
// only read: Forms read from the same packets share it (pdfsig, sign and
// the validator each read a document's fields, some several times).
type parsed struct {
	template *etree.Element // <template>; nil for a static form (not read)
	data     *etree.Element // <xfa:data>, nil without data
	tooDeep  bool           // the template nests deeper than maxDepth

	once    sync.Once
	laidOut *layout
	problem string // why the form cannot be laid out ("" when it can)
}

// lastParsed is the form parsed last: a document's form is read several
// times in one operation (its fields, signing, the self-check), and only
// one is kept, so a large template is not held after it is done with.
var lastParsed struct {
	sync.Mutex
	key parsedKey
	p   *parsed
}

// parsedKey is what a form's layout depends on.
type parsedKey struct {
	template, datasets [sha256.Size]byte
	inXDP              bool
	pages              int
}

// parse reads a dynamic form's template (raw) and data (datasets, or
// raw's own when inXDP: a whole XDP holds both), or returns the copy
// parsed last when it is the same.
func parse(raw, datasets []byte, inXDP bool, pages int) *parsed {
	key := parsedKey{sha256.Sum256(raw), sha256.Sum256(datasets), inXDP, pages}
	lastParsed.Lock()
	if lastParsed.p != nil && lastParsed.key == key {
		defer lastParsed.Unlock()
		return lastParsed.p
	}
	lastParsed.Unlock()
	p := parseXML(raw, datasets, inXDP)
	if p == nil {
		return nil
	}
	lastParsed.Lock()
	lastParsed.key, lastParsed.p = key, p
	lastParsed.Unlock()
	return p
}

// parseXML reads a form's template and data (see parse), not shared.
func parseXML(raw, datasets []byte, inXDP bool) *parsed {
	doc := etree.NewDocument()
	if doc.ReadFromBytes(raw) != nil {
		return nil
	}
	p := &parsed{template: findElement(doc.Root(), "template")}
	if p.template == nil {
		return nil
	}
	p.tooDeep = deeperThan(p.template, maxDepth)
	if inXDP {
		p.data = findElement(doc.Root(), "data")
	} else if dd := etree.NewDocument(); dd.ReadFromBytes(datasets) == nil {
		p.data = findElement(dd.Root(), "data")
	}
	return p
}

// deeperThan reports whether elements nest more than limit deep under el
// (walked without recursion).
func deeperThan(el *etree.Element, limit int) bool {
	type at struct {
		el    *etree.Element
		depth int
	}
	stack := []at{{el, 0}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur.depth > limit {
			return true
		}
		for _, c := range cur.el.ChildElements() {
			stack = append(stack, at{c, cur.depth + 1})
		}
	}
	return false
}

// Rendered reports whether the document's page already shows the form (no
// /NeedsRendering): Acrobat, or Refulgo eSign, drew it when signing.
func (f *Form) Rendered() bool { return !f.NeedsRendering }

// DetectDynamic is Detect for dynamic forms only: nil for static ones,
// whose pages are the form.
func DetectDynamic(rdr *pdf.Reader) *Form {
	if f := Detect(rdr); f != nil && f.Dynamic {
		return f
	}
	return nil
}

// Detect reads the XFA form of a document, or returns nil when it has none
// or its template cannot be read. A static form's template is not parsed.
func Detect(rdr *pdf.Reader) (form *Form) {
	defer func() {
		// digitorus/pdf panics on some malformed input.
		if recover() != nil {
			form = nil
		}
	}()
	root := rdr.Trailer().Key("Root")
	streams := Streams(root.Key("AcroForm").Key("XFA"))
	if len(streams) == 0 {
		return nil
	}
	f := &Form{NeedsRendering: root.Key("NeedsRendering").Bool(), hasOC: root.Key("OCProperties").Kind() == pdf.Dict, pages: rdr.NumPage()}
	var template, datasets, config pdf.Value
	for _, s := range streams {
		f.Packets = append(f.Packets, Packet{Name: s.Name, Ref: s.Stream.GetPtr()})
		switch s.Name {
		case "xdp":
			template, datasets = s.Stream, s.Stream
		case "template":
			template = s.Stream
		case "datasets":
			datasets = s.Stream
		case "config":
			config = s.Stream
		}
	}
	f.templateStream, f.datasetsStream, f.xdp = template, datasets, template.GetPtr() == datasets.GetPtr() && template.Kind() == pdf.Stream
	raw := ReadStream(template)
	if len(raw) == 0 {
		return nil
	}
	// Signing drops /NeedsRendering; the template, or the config, still
	// says the form is dynamic.
	configured := func() bool { return dynamicConfig(ReadStream(config)) }
	if !f.NeedsRendering && !bytes.Contains(raw, []byte("dynamic")) && !configured() {
		f.parsed = &parsed{}
		return f // static: no need to parse it
	}
	inXDP := template.GetPtr() == datasets.GetPtr() || datasets.Kind() != pdf.Stream
	var data []byte
	if !inXDP {
		data = ReadStream(datasets)
	}
	if f.parsed = parse(raw, data, inXDP, f.pages); f.parsed == nil {
		return nil
	}
	f.Dynamic = f.NeedsRendering || dynamicTemplate(f.template) || configured()
	return f
}

// dynamicConfig reports whether a config packet asks for the form to be
// laid out by the viewer (<acrobat7><dynamicRender>required, as Designer
// writes for a dynamic form).
func dynamicConfig(raw []byte) bool {
	if !bytes.Contains(raw, []byte("dynamicRender")) {
		return false
	}
	doc := etree.NewDocument()
	if doc.ReadFromBytes(raw) != nil {
		return false
	}
	el := findElement(doc.Root(), "dynamicRender")
	return el != nil && strings.TrimSpace(el.Text()) == "required"
}

// ReadStream reads a stream's decoded data, up to 64 MB.
func ReadStream(s pdf.Value) []byte {
	if s.Kind() != pdf.Stream {
		return nil
	}
	rc := s.Reader()
	defer rc.Close()
	b, _ := io.ReadAll(io.LimitReader(rc, maxPacket))
	return b
}

// findElement is el or the first descendant with the local name tag, in
// document order (walked without recursion: a template may nest deeply).
func findElement(el *etree.Element, tag string) *etree.Element {
	if el == nil {
		return nil
	}
	stack := []*etree.Element{el}
	for len(stack) > 0 {
		el = stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if el.Tag == tag {
			return el
		}
		kids := el.ChildElements()
		for i := len(kids) - 1; i >= 0; i-- {
			stack = append(stack, kids[i])
		}
	}
	return nil
}

// dynamicTemplate reports whether the template asks to be laid out by the
// viewer (Designer's "Dynamic XML Form").
func dynamicTemplate(t *etree.Element) bool {
	for _, tok := range t.Child {
		if pi, ok := tok.(*etree.ProcInst); ok && pi.Target == "formServer" && strings.Contains(pi.Inst, "defaultPDFRenderFormat") {
			return strings.Contains(pi.Inst, "dynamic")
		}
	}
	return false
}

// Drawing is a form drawn in an update: its pages, the document's own
// (placeholder) pages first, then new ones, and the catalog's entries.
type Drawing struct {
	Pages   []DrawnPage
	Catalog map[string]string
	tree    pdf.Value // the page tree's root, which new pages join
}

// DrawnPage is a page of a drawing: one of the document's (Page, whose
// dictionary gets Entries) or a new one (Page null; Ref reserved in the
// update and written by AddPages).
type DrawnPage struct {
	Page    pdf.Value
	Ref     pdf.Ptr
	Entries map[string]string
}

// New reports whether the drawing adds the page.
func (dp DrawnPage) New() bool { return dp.Page.Kind() == pdf.Null }

// DrawInto draws the form into update u (whose document is the form's):
// the document's pages become its first ones, new pages its others. The
// caller sets the document's pages' entries (with whatever else it
// changes in them) and calls AddPages.
func (f *Form) DrawInto(u *pdfwrite.Update) (*Drawing, error) {
	rdr := u.Reader()
	pages, catalog, err := f.Draw(func(body string) string { return pdfwrite.Ref(u.Add(body)) })
	if err != nil {
		return nil, err
	}
	d := &Drawing{Catalog: catalog, tree: rdr.Trailer().Key("Root").Key("Pages")}
	for i, entries := range pages {
		dp := DrawnPage{Entries: entries}
		if i < rdr.NumPage() {
			dp.Page = rdr.Page(i + 1).V
			dp.Ref = dp.Page.GetPtr()
		} else {
			if d.tree.GetPtr().GetID() == 0 {
				return nil, errors.New("the page tree is not an indirect object")
			}
			dp.Ref = u.Add("null") // written by AddPages
		}
		if dp.Ref.GetID() == 0 {
			return nil, errors.New("the page is not an indirect object")
		}
		d.Pages = append(d.Pages, dp)
	}
	return d, nil
}

// AddPages writes the drawing's new pages, with annots (references by
// page) as their /Annots, and adds them to the page tree.
func (d *Drawing) AddPages(u *pdfwrite.Update, annots map[pdf.Ptr][]string) error {
	var refs []string
	for _, dp := range d.Pages {
		if !dp.New() {
			continue
		}
		var b strings.Builder
		b.WriteString("<< /Type /Page /Parent " + pdfwrite.Ref(d.tree.GetPtr()) + " /Rotate 0")
		for _, k := range slices.Sorted(maps.Keys(dp.Entries)) {
			if v := dp.Entries[k]; v != "" {
				b.WriteString(" /" + k + " " + v)
			}
		}
		if a := annots[dp.Ref]; len(a) > 0 {
			b.WriteString(" /Annots [" + strings.Join(a, " ") + "]")
		}
		u.Set(dp.Ref, b.String()+" >>")
		refs = append(refs, pdfwrite.Ref(dp.Ref))
	}
	if len(refs) == 0 {
		return nil
	}
	repl := map[string]string{"Count": strconv.FormatInt(d.tree.Key("Count").Int64()+int64(len(refs)), 10)}
	kids, err := u.AppendTo(d.tree, "Kids", refs...)
	if err != nil {
		return err
	}
	if kids != "" {
		repl["Kids"] = kids
	}
	return u.SetWith(d.tree, repl)
}

// write writes the drawing's pages (the document's and new ones) and
// catalog entries into u.
func (d *Drawing) write(u *pdfwrite.Update) error {
	for _, dp := range d.Pages {
		if !dp.New() {
			if err := u.SetWith(dp.Page, dp.Entries); err != nil {
				return err
			}
		}
	}
	if err := d.AddPages(u, nil); err != nil {
		return err
	}
	return u.SetWith(u.Reader().Trailer().Key("Root"), d.Catalog)
}

// DisplayCopy returns a dynamic XFA form not drawn yet (nil when the
// document has none, or its pages show it) and the incremental update that
// draws it as the document's pages (size bytes read from r), for the
// viewer and for printing: nil when it cannot be drawn (Problem says why).
func DisplayCopy(r io.ReaderAt, size int64) (*Form, []byte, error) {
	u, err := pdfwrite.NewUpdate(r, size)
	if err != nil {
		return nil, nil, err
	}
	f := DetectDynamic(u.Reader())
	if f == nil || f.Rendered() || f.Problem() != "" {
		return f, nil, nil
	}
	d, err := f.DrawInto(u)
	if err != nil {
		return f, nil, err
	}
	if err := d.write(u); err != nil {
		return f, nil, err
	}
	tail, err := u.Bytes()
	return f, tail, err
}

// ErrUnsupported is returned for forms whose layout this package cannot
// follow (tables, page breaks inside positioned content, leaders…).
var ErrUnsupported = errors.New("this XFA form's layout is not supported")

// Unshown says why the document's page does not show the form (it is not
// drawn in the file and cannot be drawn), or "" when it shows or can.
func (f *Form) Unshown() string {
	if f.Rendered() {
		return ""
	}
	return f.Problem()
}

// Problem says why the form cannot be drawn ("“table” layout"), or ""
// when it can.
func (f *Form) Problem() string {
	f.layout()
	return f.problem
}

// DataPacket reports whether an XFA packet named name holds the form's
// data or state (filling the form, or signing it, writes it again) rather
// than its design, and raw, its content, is only that: the XDP's opening or
// closing tag for the preamble and postamble, else one element named for
// the packet. Design smuggled into a data packet is design.
func DataPacket(name string, raw []byte) bool {
	switch name {
	case "preamble", "xdp:xdp":
		return xdpOpen.Match(raw)
	case "postamble", "</xdp:xdp>":
		return xdpClose.Match(raw)
	case "datasets", "form", "xfdf", "xmpmeta":
		return soleRoot(raw) == name
	}
	return false
}

// soleRoot is the local name of an XML document's root element, read
// without building the tree: "" unless it is well formed with one root.
func soleRoot(raw []byte) string {
	d := xml.NewDecoder(bytes.NewReader(raw))
	root, depth := "", 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			if depth != 0 {
				return ""
			}
			return root
		}
		if err != nil {
			return ""
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				if root != "" {
					return "" // a second root
				}
				root = t.Name.Local
			}
			depth++
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				return ""
			}
		}
	}
}

// xdpOpen and xdpClose are an XDP's preamble (its declaration and opening
// tag) and postamble.
var (
	xdpOpen  = regexp.MustCompile(`^\s*(<\?xml[^<>]*\?>\s*)?<([\w.-]+:)?xdp(\s[^<>]*)?>\s*$`)
	xdpClose = regexp.MustCompile(`^\s*</([\w.-]+:)?xdp\s*>\s*$`)
)

// SameXML reports whether two XML documents are the same once written
// alike: attributes in order, whitespace between elements, comments and
// processing instructions (Designer's notes) ignored. A form rewritten by
// another tool keeps its meaning.
func SameXML(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	ca, ok1 := canonicalXML(a)
	cb, ok2 := canonicalXML(b)
	return ok1 && ok2 && ca == cb
}

// canonicalXML fails for anything but one root element nested at most
// maxDepth deep: what is not compared must not count as the same.
func canonicalXML(b []byte) (string, bool) {
	doc := etree.NewDocument()
	if doc.ReadFromBytes(b) != nil || len(doc.ChildElements()) != 1 {
		return "", false
	}
	var sb strings.Builder
	if !canonElement(&sb, doc.Root(), 0) {
		return "", false
	}
	return sb.String(), true
}

func canonElement(sb *strings.Builder, el *etree.Element, depth int) bool {
	if depth > maxDepth {
		return false
	}
	sb.WriteString("<" + el.Space + ":" + el.Tag)
	attrs := make([]string, 0, len(el.Attr))
	for _, a := range el.Attr {
		attrs = append(attrs, a.Space+":"+a.Key+"="+a.Value)
	}
	slices.Sort(attrs)
	for _, a := range attrs {
		sb.WriteString(" " + a)
	}
	sb.WriteString(">")
	for _, tok := range el.Child {
		switch t := tok.(type) {
		case *etree.Element:
			if !canonElement(sb, t, depth+1) {
				return false
			}
		case *etree.CharData:
			if s := strings.TrimSpace(t.Data); s != "" {
				sb.WriteString(t.Data)
			}
		}
	}
	sb.WriteString("</>")
	return true
}
