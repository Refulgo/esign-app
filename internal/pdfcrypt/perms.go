package pdfcrypt

// Perms is what an encrypted document allows a reader who opened it
// without its permissions password (the user access permissions, /P).
type Perms struct {
	Print     Print `json:"print"`
	Modify    bool  `json:"modify"`    // change the content (bit 4)
	Copy      bool  `json:"copy"`      // copy text and images (bit 5)
	Annotate  bool  `json:"annotate"`  // comments and form fields (bit 6)
	FillForms bool  `json:"fillForms"` // fill in and sign form fields (bit 9)
	Assemble  bool  `json:"assemble"`  // insert, rotate and delete pages (bit 11)
}

// Print is how a document may be printed.
type Print string

const (
	PrintNone Print = "none"
	PrintLow  Print = "low"  // degraded, as an image
	PrintHigh Print = "high" // faithfully
)

// The /P bits (from 1, ISO 32000-2 Table 22).
const (
	bitPrint    = 1 << 2
	bitModify   = 1 << 3
	bitCopy     = 1 << 4
	bitAnnotate = 1 << 5
	bitFill     = 1 << 8
	bitAccess   = 1 << 9
	bitAssemble = 1 << 10
	bitPrintHQ  = 1 << 11
)

// PermsOf reads /P (revision R: before 3 only the first six bits count,
// and each of them stands for the later ones).
func PermsOf(p int32, R int) Perms {
	has := func(b int32) bool { return p&b != 0 }
	ps := Perms{Modify: has(bitModify), Copy: has(bitCopy), Annotate: has(bitAnnotate), Print: PrintNone}
	if R < 3 {
		ps.FillForms, ps.Assemble = ps.Annotate, ps.Modify
		if has(bitPrint) {
			ps.Print = PrintHigh
		}
		return ps
	}
	ps.FillForms = has(bitFill) || ps.Annotate
	ps.Assemble = has(bitAssemble) || ps.Modify
	switch {
	case has(bitPrint) && has(bitPrintHQ):
		ps.Print = PrintHigh
	case has(bitPrint):
		ps.Print = PrintLow
	}
	return ps
}

// P is /P for these permissions (R 3 and later): the reserved bits as
// required, and access for assistive technology always allowed.
func (p Perms) P() int32 {
	v := uint32(0xFFFFF0C0) | bitAccess
	set := func(on bool, b uint32) {
		if on {
			v |= b
		}
	}
	set(p.Print == PrintLow || p.Print == PrintHigh, bitPrint)
	set(p.Print == PrintHigh, bitPrintHQ)
	set(p.Modify, bitModify)
	set(p.Copy, bitCopy)
	set(p.Annotate, bitAnnotate)
	set(p.FillForms, bitFill)
	set(p.Assemble, bitAssemble)
	return int32(v)
}

// Allowed is what a reader of the document may do: everything without
// encryption (h nil) or with the permissions password, else Perms.
func (h *Handler) Allowed() Perms {
	if h == nil || h.Owner {
		return AllPerms
	}
	return h.Perms
}

// AllPerms allows everything.
var AllPerms = Perms{Print: PrintHigh, Modify: true, Copy: true, Annotate: true, FillForms: true, Assemble: true}

// All reports whether the permissions restrict nothing.
func (p Perms) All() bool { return p == AllPerms }
