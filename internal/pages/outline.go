package pages

import (
	"fmt"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// maxBookmarks bounds the bookmarks read from one source.
const maxBookmarks = 20000

// srcMark is a bookmark of a source, read once (a split assembles the same
// source again for every part).
type srcMark struct {
	item pdf.Value // the outline item
	// dest is where it goes, resolved to an explicit destination (null for
	// none); page is the source page it shows (-1: no page of the source's
	// tree, -2: a page not in it, never kept).
	dest pdf.Value
	page int
	// action is a non-go-to action (null for none).
	action pdf.Value
	kids   []*srcMark
}

// bookmark is an entry of the new outline.
type bookmark struct {
	title string // written as is (a PDF string)
	// target is "/Dest …" or "/A …"; empty for an entry that only groups
	// others.
	target string
	extra  string // /C, /F
	open   bool
	kids   []*bookmark
}

// outline writes the new document's bookmarks and returns the reference
// to their root ("" when there are none). Each source's bookmarks are kept
// for the pages kept, those of a named source under an entry with its name
// (as Acrobat merges files); a bookmark to a page left out is dropped, its
// own bookmarks taking its place.
func (a *assembler) outline() (string, error) {
	var top []*bookmark
	for _, src := range a.srcs {
		if len(src.newPage) == 0 {
			continue // none of its pages is used
		}
		if src.marks == nil {
			n := 0
			src.marks = append([]*srcMark{}, readMarks(src, src.rdr.Trailer().Key("Root").Key("Outlines").Key("First"), 0, &n)...)
		}
		marks, err := a.bookmarks(src, src.marks)
		if err != nil {
			return "", err
		}
		if src.name == "" {
			top = append(top, marks...)
			continue
		}
		top = append(top, &bookmark{
			title:  pdfwrite.Text(src.name),
			target: fmt.Sprintf("/Dest [%s /Fit]", pdfwrite.ObjRef(src.first)),
			kids:   marks,
		})
	}
	if len(top) == 0 {
		return "", nil
	}
	root := a.doc.Reserve()
	first, last, count := a.writeBookmarks(top, root)
	a.doc.Set(root, fmt.Sprintf("<< /Type /Outlines /First %s /Last %s /Count %d >>", first, last, count))
	return pdfwrite.ObjRef(root), nil
}

// readMarks reads the outline items from item on (siblings, by /Next) with
// their own items.
func readMarks(src *source, item pdf.Value, depth int, n *int) []*srcMark {
	var out []*srcMark
	seen := map[pdf.Ptr]bool{}
	for ; item.Kind() == pdf.Dict && depth < maxDepth && *n < maxBookmarks; item = item.Key("Next") {
		ptr := item.GetPtr()
		if seen[ptr] {
			break
		}
		seen[ptr] = true
		*n++
		m := &srcMark{item: item, page: -1, kids: readMarks(src, item.Key("First"), depth+1, n)}
		dest := item.Key("Dest")
		if act := item.Key("A"); dest.IsNull() && !act.IsNull() {
			if act.Key("S").Name() != "GoTo" {
				m.action = act
			}
			dest = act.Key("D")
		}
		if dest = src.resolveDest(dest); dest.Kind() == pdf.Array && dest.Len() > 0 {
			m.dest = dest
			if page := dest.Index(0); page.Kind() == pdf.Dict {
				m.page = -2
				if i, ok := src.pageIdx[page.GetPtr()]; ok {
					m.page = i
				}
			}
		}
		out = append(out, m)
	}
	return out
}

// bookmarks writes the bookmarks of marks kept in this assembly: one to a
// page left out is dropped, its own taking its place.
func (a *assembler) bookmarks(src *source, marks []*srcMark) ([]*bookmark, error) {
	var out []*bookmark
	for _, m := range marks {
		kids, err := a.bookmarks(src, m.kids)
		if err != nil {
			return nil, err
		}
		_, kept := src.newPage[m.page]
		kept = kept || m.page == -1
		if !kept || (m.dest.IsNull() && m.action.IsNull() && len(kids) == 0) {
			out = append(out, kids...) // its page is gone, or it is empty
			continue
		}
		b := &bookmark{title: "()", open: m.item.Key("Count").Int64() > 0, kids: kids}
		parent := m.item.GetPtr()
		if t := m.item.Key("Title"); t.Kind() == pdf.String {
			if b.title, err = a.direct(src, t, parent, 1); err != nil {
				return nil, err
			}
		}
		switch {
		case !m.action.IsNull():
			s, err := a.value(src, m.action, parent, 1)
			if err != nil {
				return nil, err
			}
			b.target = "/A " + s
		case !m.dest.IsNull():
			// Explicit, as the names of sources other than the first are
			// not kept.
			s, err := a.direct(src, m.dest, m.dest.GetPtr(), 1)
			if err != nil {
				return nil, err
			}
			b.target = "/Dest " + s
		}
		for _, k := range []string{"C", "F"} {
			if v := m.item.Key(k); !v.IsNull() {
				s, err := a.value(src, v, parent, 1)
				if err != nil {
					return nil, err
				}
				b.extra += " /" + k + " " + s
			}
		}
		out = append(out, b)
	}
	return out, nil
}

// resolveDest turns a named destination into the array it names (in the
// catalog's /Dests, or the /Names /Dests tree).
func (s *source) resolveDest(dest pdf.Value) pdf.Value {
	root := s.rdr.Trailer().Key("Root")
	switch dest.Kind() {
	case pdf.Name:
		dest = root.Key("Dests").Key(dest.Name())
	case pdf.String:
		if s.dests == nil {
			s.dests = map[string]pdf.Value{}
			readNames(root.Key("Names").Key("Dests"), s.dests, 0)
		}
		dest = s.dests[dest.RawString()]
	}
	if dest.Kind() == pdf.Dict {
		dest = dest.Key("D")
	}
	return dest
}

// readNames reads a name tree's entries into m.
func readNames(node pdf.Value, m map[string]pdf.Value, depth int) {
	if node.Kind() != pdf.Dict || depth > maxDepth || len(m) > maxBookmarks*4 {
		return
	}
	names := node.Key("Names")
	for i := 0; i+1 < names.Len(); i += 2 {
		if k := names.Index(i).RawString(); m[k].IsNull() {
			m[k] = names.Index(i + 1)
		}
	}
	kids := node.Key("Kids")
	for i := 0; i < kids.Len(); i++ {
		readNames(kids.Index(i), m, depth+1)
	}
}

// writeBookmarks writes marks as the entries under parent and returns the
// first and last, and how many entries show when parent is open.
func (a *assembler) writeBookmarks(marks []*bookmark, parent int) (first, last string, count int) {
	nums := make([]int, len(marks))
	for i := range marks {
		nums[i] = a.doc.Reserve()
	}
	for i, m := range marks {
		var b strings.Builder
		fmt.Fprintf(&b, "<< /Title %s /Parent %s", m.title, pdfwrite.ObjRef(parent))
		if i > 0 {
			b.WriteString(" /Prev " + pdfwrite.ObjRef(nums[i-1]))
		}
		if i < len(marks)-1 {
			b.WriteString(" /Next " + pdfwrite.ObjRef(nums[i+1]))
		}
		count++
		if len(m.kids) > 0 {
			f, l, c := a.writeBookmarks(m.kids, nums[i])
			if m.open {
				count += c
			} else {
				c = -c
			}
			fmt.Fprintf(&b, " /First %s /Last %s /Count %d", f, l, c)
		}
		if m.target != "" {
			b.WriteString(" " + m.target)
		}
		b.WriteString(m.extra + " >>")
		a.doc.Set(nums[i], b.String())
	}
	return pdfwrite.ObjRef(nums[0]), pdfwrite.ObjRef(nums[len(nums)-1]), count
}
