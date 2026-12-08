package sign

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/integrity"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/digitorus/pdf"
)

// Evidence is the validation data for a signature's long-term validation
// (PAdES B-LT): revocation answers for every certificate below the trust
// anchors of the signer and timestamp chains, and those certificates.
type Evidence struct {
	OCSPs, CRLs [][]byte
	Certs       []*x509.Certificate
	// Missing names what could not be covered; empty means the signature
	// will validate as LTV.
	Missing []string
}

// CollectEvidence fetches revocation data for the signer's chain (cert and
// the issuers in chain) and, when timestamped, the authority's (tsaChain,
// signer first), as validated against store now. Only answers the
// validator accepts as "good" are kept. The certificates are checked in
// parallel.
func CollectEvidence(ctx context.Context, store *trust.Store, f *revocation.Fetcher, cert *x509.Certificate, chain, tsaChain []*x509.Certificate) Evidence {
	ctx, cancel := context.WithTimeout(ctx, evidenceTimeout)
	defer cancel()
	var ev Evidence
	now := time.Now()
	seen, checked := map[string]bool{}, map[string]bool{}
	type check struct {
		cert, issuer *x509.Certificate
		res          revocation.Result
		raw          []byte
	}
	var checks []check
	cover := func(leaf *x509.Certificate, others []*x509.Certificate, eku x509.ExtKeyUsage, what string, usages ...string) {
		anchored, _, anchor := validate.AnchoredChain(leaf, others, store, now, eku, usages...)
		if anchor < 0 {
			ev.Missing = append(ev.Missing, fmt.Sprintf("%s %s is not trusted", what, eutl.DisplayName(leaf)))
			return
		}
		for i := 0; i <= anchor; i++ {
			fp := eutl.Fingerprint(anchored[i])
			if !seen[fp] {
				seen[fp] = true
				ev.Certs = append(ev.Certs, anchored[i])
			}
			if i < anchor && !checked[fp] {
				checked[fp] = true
				checks = append(checks, check{cert: anchored[i], issuer: anchored[i+1]})
			}
		}
	}
	if cert != nil { // nil for a document timestamp: its authority only
		cover(cert, chain, x509.ExtKeyUsageAny, "the signer's certificate", eutl.TypeCAQC)
	}
	if len(tsaChain) > 0 {
		cover(tsaChain[0], tsaChain, x509.ExtKeyUsageTimeStamping, "the timestamp authority", eutl.TypeQTST, eutl.TypeCAQC)
	}

	var wg sync.WaitGroup
	for i := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &checks[i]
			c.res, c.raw = revocation.CheckRaw(ctx, c.cert, c.issuer, now, revocation.Pool{}, f)
		}()
	}
	wg.Wait()
	for _, c := range checks {
		switch {
		case c.res.Status != revocation.Good || len(c.raw) == 0:
			detail := c.res.Detail
			if detail == "" {
				detail = c.res.Status
			}
			ev.Missing = append(ev.Missing, fmt.Sprintf("%s (%s)", eutl.DisplayName(c.cert), detail))
		case c.res.Evidence.Method == "ocsp":
			ev.OCSPs = append(ev.OCSPs, c.raw)
		default:
			ev.CRLs = append(ev.CRLs, c.raw)
		}
	}
	return ev
}

// evidenceTimeout bounds CollectEvidence: one responder, then a CRL, per
// certificate, all at once.
const evidenceTimeout = 45 * time.Second

// SignLTV signs the size bytes of r as req says (Sign) with validation
// data for long-term validation: in a DSS update after the signature
// (nil when nothing was found), or in the signature itself, collected
// first (adbe-revocationInfoArchival, as Acrobat does), when
// req.RevocationInSignature asks for it or no update may follow it: the signature allows no later
// change (a certification with no changes allowed, a lock), which Acrobat
// holds any later update against, a DSS too; or the document is a dynamic
// XFA form, which Acrobat reports as changed after signing by any later
// update (it signs them with the data inside, as here). The timestamp
// authority's chain cannot be covered there: its certificate is known only
// once the token is in. progress is told each step ("validation-data",
// "signing"). info describes the signature written.
func SignLTV(ctx context.Context, store *trust.Store, f *revocation.Fetcher, r io.ReaderAt, size int64, req Request, progress func(string)) (tail, dss []byte, info Signed, ev Evidence, err error) {
	id := req.Identity
	why := ""
	final, form := inspect(r, size, req)
	switch {
	case final:
		why = "nothing may be added after a signature that allows no changes"
	case req.RevocationInSignature:
		why = "it cannot be embedded in the signature"
	case form:
		why = "nothing may be added after a signature on an XFA form"
	}
	if why != "" {
		progress("validation-data")
		ev = CollectEvidence(ctx, store, f, id.Cert, id.Chain, nil)
		if req.TSA != nil {
			ev.Missing = append(ev.Missing, "the timestamp authority's revocation data ("+why+")")
		}
		req.Revocation = &ev
		progress("signing")
		tail, info, err = Sign(ctx, r, size, req)
		return tail, nil, info, ev, err
	}
	progress("signing")
	tail, info, err = Sign(ctx, r, size, req)
	if err != nil {
		return nil, nil, info, ev, err
	}
	progress("validation-data")
	ev = CollectEvidence(ctx, store, f, id.Cert, id.Chain, info.TSAChain)
	if len(ev.OCSPs)+len(ev.CRLs) > 0 {
		dss, err = AppendDSS(pdfwrite.Concat(r, size, tail), size+int64(len(tail)), VRIEntry{info.Contents, ev})
	}
	return tail, dss, info, ev, err
}

// SigEvidence is what AddValidationData found for one signature.
type SigEvidence struct {
	Field string `json:"field"`
	// Missing names what could not be covered; empty means the signature
	// is now LTV.
	Missing []string `json:"missing"`
}

// AddValidationData returns an incremental update adding validation data
// for every signature of the document (size bytes of r), signed by anyone,
// as Acrobat's "Add Verification Information" does, with what each still
// lacks. It refuses a document whose signatures allow no later change (a
// certification with no changes allowed, a lock): the update would
// invalidate them. update is nil when nothing could be fetched.
func AddValidationData(ctx context.Context, store *trust.Store, f *revocation.Fetcher, r io.ReaderAt, size int64) (update []byte, found []SigEvidence, err error) {
	rdr, err := pdfread.Reader(r, size)
	if err != nil {
		return nil, nil, fmt.Errorf("the document cannot be read: %w", err)
	}
	fields := pdfsig.ReadWith(rdr, r, size)
	var signed []pdfsig.Field
	for _, fl := range fields {
		if fl.Signed {
			signed = append(signed, fl)
		}
	}
	if len(signed) == 0 {
		return nil, nil, &Refusal{"The document has no signatures."}
	}
	if p := changes.PolicyOf(fields); p.XFA {
		return nil, nil, ErrXFAUpdate
	} else if !p.Allows(changes.DSS, "") {
		return nil, nil, &Refusal{"A signature of this document allows no changes after it (certified with no changes allowed, or locked): adding validation data would invalidate it."}
	}

	// Each signature is read here, one at a time: the document's reader is
	// not safe for concurrent use (it caches the objects it resolves). Only
	// the revocation requests run in parallel.
	found = make([]SigEvidence, len(signed))
	entries := make([]VRIEntry, len(signed)) // nil Contents: nothing to add
	var wg sync.WaitGroup
	for i, fl := range signed {
		found[i].Field = fl.Name
		res := integrity.Check(fl.Value, r, size)
		if res.Kind != integrity.OK {
			found[i].Missing = []string{"the signature itself does not verify"}
			continue
		}
		contents := []byte(fl.Value.Key("Contents").RawString())
		var cert *x509.Certificate
		var chain, tsa []*x509.Certificate
		if res.Timestamp != nil {
			tsa = res.Timestamp.Certificates
		}
		if !res.DocTimestamp {
			cert, chain = res.Signer, res.CMS.Certificates
		}
		wg.Go(func() {
			ev := CollectEvidence(ctx, store, f, cert, chain, tsa)
			found[i].Missing = ev.Missing
			if len(ev.OCSPs)+len(ev.CRLs) > 0 {
				entries[i] = VRIEntry{Contents: contents, Evidence: ev}
			}
		})
	}
	wg.Wait()
	add := slices.DeleteFunc(entries, func(e VRIEntry) bool { return e.Contents == nil })
	if len(add) == 0 {
		return nil, found, nil
	}
	update, err = AppendDSS(r, size, add...)
	return update, found, err
}

// VRIEntry is one signature's validation data: its /Contents value (the
// padded CMS, whose SHA-1 keys the signature's VRI entry) and evidence.
type VRIEntry struct {
	Contents []byte
	Evidence Evidence
}

// AppendDSS returns an incremental update adding the entries' evidence to
// the document's security store (creating it when there is none), with a
// VRI entry per signature. Data several signatures share is stored once.
func AppendDSS(r io.ReaderAt, size int64, entries ...VRIEntry) ([]byte, error) {
	u, err := newUpdate(r, size)
	if err != nil {
		return nil, err
	}
	stored := map[[32]byte]string{}
	added := map[string][]string{} // DSS key → new refs
	store := func(key string, items [][]byte) []string {
		refs := make([]string, len(items))
		for i, b := range items {
			h := sha256.Sum256(b)
			if refs[i] = stored[h]; refs[i] == "" {
				refs[i] = pdfwrite.Ref(u.Add(pdfwrite.Stream("", b)))
				stored[h] = refs[i]
				added[key] = append(added[key], refs[i])
			}
		}
		return refs
	}
	vris := map[string]string{}
	for _, e := range entries {
		certs := make([][]byte, len(e.Evidence.Certs))
		for i, c := range e.Evidence.Certs {
			certs[i] = c.Raw
		}
		// The signature's own entry, keyed by the SHA-1 of its /Contents.
		vri := "<<"
		for _, k := range []struct {
			vri, dss string
			items    [][]byte
		}{{"Cert", "Certs", certs}, {"CRL", "CRLs", e.Evidence.CRLs}, {"OCSP", "OCSPs", e.Evidence.OCSPs}} {
			if refs := store(k.dss, k.items); len(refs) > 0 {
				vri += fmt.Sprintf(" /%s [%s]", k.vri, strings.Join(refs, " "))
			}
		}
		vris[fmt.Sprintf("%X", sha1.Sum(e.Contents))] = vri + " >>"
	}

	root := u.Reader().Trailer().Key("Root")
	dss := root.Key("DSS")
	repl := map[string]string{}
	if dss.Kind() != pdf.Dict {
		repl["Type"] = "/DSS"
	}
	for k, refs := range added {
		s, err := u.AppendTo(dss, k, refs...)
		if err != nil {
			return nil, err
		}
		if s != "" {
			repl[k] = s
		}
	}
	vriDict, err := u.DictWith(dss, "VRI", vris)
	if err != nil {
		return nil, err
	}
	if vriDict != "" {
		repl["VRI"] = vriDict
	}
	dssEntry, err := u.DictWith(root, "DSS", repl)
	if err != nil {
		return nil, err
	}
	rootRepl := map[string]string{}
	if dssEntry != "" {
		rootRepl["DSS"] = dssEntry
	}
	if err := declarePAdES(r, root, rootRepl); err != nil {
		return nil, err
	}
	if len(rootRepl) > 0 {
		if err := u.SetWith(root, rootRepl); err != nil {
			return nil, err
		}
	}
	return u.Bytes()
}

// esicLevel is the ETSI developer extension level for PAdES document
// security stores and document timestamps (ETSI TS 102 778-4, EN 319 142-1;
// the prefix ESIC is registered with ISO for ETSI), over PDF 1.7.
const esicLevel = 1

// declarePAdES puts the PAdES extension in repl, the catalog's new
// entries, when the document needs it declared (padesExtension).
func declarePAdES(r io.ReaderAt, root pdf.Value, repl map[string]string) error {
	ext, err := padesExtension(r, root)
	if ext != "" {
		repl["Extensions"] = ext
	}
	return err
}

// padesExtension returns the catalog's /Extensions with the ESIC extension
// a DSS or document timestamp needs in a PDF 1.x document ("" when nothing
// is to change: PDF 2.0, which has both, or the extension already
// declared at this level or higher). Other prefixes (ADBE: AES-256 is level
// 8) are kept as they are. The dictionary is written inline in the catalog
// (an indirect one is copied), so the earlier revision's objects are left
// alone and the change is the catalog's /Extensions, which changes reports
// through the DSS or timestamp it comes with.
func padesExtension(r io.ReaderAt, root pdf.Value) (string, error) {
	if pdfVersion(r, root) >= 20 {
		return "", nil
	}
	ext := root.Key("Extensions")
	esic := ext.Key("ESIC")
	declared := func(d pdf.Value) bool {
		return d.Kind() == pdf.Dict && d.Key("BaseVersion").Name() == "1.7" && d.Key("ExtensionLevel").Int64() >= esicLevel
	}
	ours := fmt.Sprintf("<< /BaseVersion /1.7 /ExtensionLevel %d >>", esicLevel)
	switch esic.Kind() {
	case pdf.Dict:
		if declared(esic) {
			return "", nil
		}
	case pdf.Array: // several extensions under one prefix (ISO 32000-2)
		for i := range esic.Len() {
			if declared(esic.Index(i)) {
				return "", nil
			}
		}
		arr, err := pdfwrite.ArrayWith(esic, ours)
		if err != nil {
			return "", err
		}
		ours = arr
	}
	if ext.Kind() != pdf.Dict {
		return "<< /ESIC " + ours + " >>", nil
	}
	return pdfwrite.SerializeWith(ext, map[string]string{"ESIC": ours})
}

// pdfVersion is the document's version ×10 (17 for 1.7): the header's, or
// the catalog's /Version when later. 0 when unreadable.
func pdfVersion(r io.ReaderAt, root pdf.Value) int {
	parse := func(s string) int {
		var major, minor int
		if _, err := fmt.Sscanf(s, "%d.%d", &major, &minor); err != nil {
			return 0
		}
		return major*10 + minor
	}
	head := make([]byte, 1024)
	n, _ := r.ReadAt(head, 0)
	v := 0
	if i := bytes.Index(head[:n], []byte("%PDF-")); i >= 0 {
		v = parse(string(head[i+5 : min(n, i+8)]))
	}
	return max(v, parse(root.Key("Version").Name()))
}
