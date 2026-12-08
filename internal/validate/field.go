package validate

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/integrity"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/qualified"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/digitorus/pdf"
)

// Validation time sources.
const (
	TimeTimestamp   = "timestamp"
	TimeSigningTime = "signing-time"
	TimeCurrent     = "current"
)

// perSignature bounds the work (mostly network) for one signature.
const perSignature = 30 * time.Second

// Document validates every signed field of the file, in signing order,
// calling emit (if not nil) after each one. fetch asks certificate
// authorities for revocation status when opts.Online is set.
func Document(ctx context.Context, r io.ReaderAt, size int64, store *trust.Store, opts Options, fetch *revocation.Fetcher, emit func(Signature)) ([]Signature, error) {
	fields, err := pdfsig.Read(r, size)
	if err != nil {
		return nil, fmt.Errorf("could not read the document structure: %w", err)
	}
	d := &document{r: r, size: size, store: store, opts: opts}
	if opts.Online {
		d.fetch = fetch
	}
	if rdr, err := pdfread.Reader(r, size); err == nil {
		d.dss = revocation.FromDSS(pdfsig.ReadDSS(rdr))
	}
	var out []Signature
	for _, f := range fields {
		if !f.Signed {
			continue
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		// Each signature's permissions govern every later change.
		d.policy.Add(f)
		sctx, cancel := context.WithTimeout(ctx, perSignature)
		s := d.safeField(sctx, f)
		cancel()
		out = append(out, s)
		if emit != nil {
			emit(s)
		}
	}
	protect(out)
	return out, nil
}

// safeField validates one field. A panic (the PDF and CMS parsers panic on
// some malformed input) leaves the signature unchecked rather than ending
// the run; it is not reported as a broken signature, since the fault may
// be Refulgo eSign's own.
func (d *document) safeField(ctx context.Context, f pdfsig.Field) (sig Signature) {
	defer func() {
		if v := recover(); v != nil {
			sig = header(f)
			sig.Status = Unknown
			sig.Checks = []Check{{ID: "integrity", Label: checkLabels["integrity"], State: Warn, Detail: fmt.Sprintf("The signature could not be checked (%v).", v)}}
		}
	}()
	return d.field(ctx, f)
}

type document struct {
	r      io.ReaderAt
	size   int64
	store  *trust.Store
	opts   Options
	fetch  *revocation.Fetcher
	dss    revocation.Pool // read once per document
	policy changes.Policy
}

// header is what the signature dictionary itself says.
func header(f pdfsig.Field) Signature {
	sig := Signature{
		FieldName:    f.Name,
		FieldLabel:   f.Label(),
		Rect:         f.Rect,
		Revision:     f.Revision,
		SubFilter:    f.Value.Key("SubFilter").Name(),
		Coverage:     f.Coverage,
		Layers:       f.Layers,
		MDP:          f.MDP,
		Reason:       f.Value.Key("Reason").Text(),
		Location:     f.Value.Key("Location").Text(),
		ContactInfo:  f.Value.Key("ContactInfo").Text(),
		DocTimestamp: f.Value.Key("SubFilter").Name() == "ETSI.RFC3161",
		Initials:     f.Extra,
	}
	if f.Page > 0 {
		p := f.Page
		sig.Page = &p
	}
	return sig
}

// field validates one signed field.
func (d *document) field(ctx context.Context, f pdfsig.Field) Signature {
	sig := header(f)
	ir := integrity.Check(f.Value, d.r, d.size)
	leaf := ir.Signer
	var embedded []*x509.Certificate
	if ir.CMS != nil {
		embedded = ir.CMS.Certificates
	}
	if leaf != nil {
		sig.SignerName, sig.SignerEmail = eutl.DisplayName(leaf), email(leaf)
	} else {
		sig.SignerName = f.Value.Key("Name").Text()
	}

	// The revocation data the signature and the document carry.
	pool := revocation.FromCMS(ir.CMS).Merge(d.dss)

	// Timestamp: over the signature value, or the document timestamp itself.
	var tsSource trust.Source
	var tsa tsaFacts
	var tsChain []*x509.Certificate
	tsAnchor := -1
	if ts := ir.Timestamp; ts != nil && len(ts.Certificates) > 0 && ir.TSKind == integrity.TSOK {
		// Like Acrobat, any EU anchor vouches for a timestamp authority; a
		// QTST anchor makes it a qualified timestamp.
		var src trust.Source
		tsChain, src, tsAnchor = AnchoredChain(ts.Certificates[0], ts.Certificates, d.store, ts.Time, x509.ExtKeyUsageTimeStamping, eutl.TypeQTST, eutl.TypeCAQC)
		trusted := tsAnchor >= 0
		// RFC 3161: the authority's certificate is for timestamps alone.
		if trusted {
			tsa.usage = TimestampUsageProblem(ts.Certificates[0])
			trusted = tsa.usage == ""
		}
		// The authority's chain, checked for revocation at the token's
		// time (a document timestamp's chain is checked below, as its
		// signer's). A certificate revoked by then voids the token.
		if trusted && !sig.DocTimestamp && tsAnchor > 0 {
			tsa.chain, tsa.revs = tsChain, checkChain(ctx, tsChain, tsAnchor, ts.Time, pool, d.fetch)
			for i, r := range tsa.revs {
				if r.Status == revocation.Revoked && r.RevokedAt != nil && !r.RevokedAt.After(ts.Time) && tsa.revoked == "" {
					tsa.revoked = fmt.Sprintf("The timestamp authority's certificate %s was revoked on %s, before the timestamp was made, so the timestamp proves nothing.", eutl.DisplayName(tsChain[i]), r.RevokedAt.Local().Format("2 Jan 2006 15:04"))
					trusted = false
				}
			}
		}
		if trusted {
			tsSource = src
		}
		t := ts.Time
		sig.Timestamp = &Timestamp{Time: t, Authority: eutl.DisplayName(ts.Certificates[0]), Trusted: trusted, ValidTo: ts.Certificates[0].NotAfter}
		// Qualified only through an EU anchor (see the signature's
		// qualification below).
		if trusted && src.Kind == trust.SourceEUTL {
			sig.Timestamp.Qualified, sig.Timestamp.Service = qualified.Timestamp(tsChain, t, d.store)
		}
		sig.SignedAt, sig.SignedAtSource = &t, "timestamp"
	}
	claimed := claimedTime(ir, f.Value)
	if sig.SignedAt == nil && claimed != nil {
		sig.SignedAt, sig.SignedAtSource = claimed, "signer-clock"
	}

	// The signing time: qualification and LTV are judged at it, whatever
	// time mode is chosen. It is also the validation time, unless the
	// current time is.
	now := time.Now()
	signedAt, signedAtSource := now, TimeCurrent
	switch {
	case sig.Timestamp != nil && sig.Timestamp.Trusted:
		signedAt, signedAtSource = sig.Timestamp.Time, TimeTimestamp
	case claimed != nil:
		signedAt, signedAtSource = *claimed, TimeSigningTime
	}
	sig.ValidationTime, sig.ValidationTimeSource = signedAt, signedAtSource
	if d.opts.CurrentTime {
		sig.ValidationTime, sig.ValidationTimeSource = now, TimeCurrent
	}

	// Chain at the validation time. A document timestamp's certificate must
	// be for timestamping, whatever the profile.
	usage, eku := eutl.TypeCAQC, x509.ExtKeyUsageAny
	if sig.DocTimestamp {
		usage, eku = eutl.TypeQTST, x509.ExtKeyUsageTimeStamping
	}
	var chain []*x509.Certificate
	anchor := -1
	if leaf != nil {
		var src trust.Source
		chain, src, anchor = AnchoredChain(leaf, embedded, d.store, sig.ValidationTime, eku, usage)
		if anchor >= 0 {
			sig.Trust = &src
		} else {
			chain = issuerWalk(leaf, embedded)
		}
	}
	sig.Certs = slices.Clone(chain)
	slices.Reverse(sig.Certs)
	for i, c := range sig.Certs {
		role := "intermediate"
		switch {
		case i == len(sig.Certs)-1:
			role = "leaf"
		case i == 0 && c.CheckSignatureFrom(c) == nil:
			role = "root"
		}
		sig.Chain = append(sig.Chain, describe(c, role, sig.Trust != nil && i == 0))
		if na := c.NotAfter; sig.ExpiresAt == nil || na.Before(*sig.ExpiresAt) {
			sig.ExpiresAt = &na
		}
	}

	// Qualification is only claimed for an intact signature whose chain
	// reaches an EU trust anchor: the list matches certificates by name and
	// key identifier, which an untrusted chain could copy.
	if leaf != nil && !sig.DocTimestamp {
		if euTrusted := sig.Trust != nil && sig.Trust.Kind == trust.SourceEUTL; ir.Kind == integrity.OK && euTrusted {
			sig.Qualified = qualified.Signature(chain, signedAt, d.store)
		} else {
			sig.Qualified.Detail = "Not qualified: the signature does not verify against the EU trusted lists"
		}
	}

	// Revocation of every certificate below the anchor, and LTV.
	var revs []revocation.Result
	if anchor > 0 {
		revs = checkChain(ctx, chain, anchor, sig.ValidationTime, pool, d.fetch)
		for i := range revs {
			sig.Chain[len(sig.Chain)-1-i].Revocation = &revs[i]
		}
		// LTV is judged at the signing time, whatever time mode is chosen;
		// at the validation time, the checks above already tell.
		if signedAt.Equal(sig.ValidationTime) {
			sig.LTV = embeddedGood(revs)
		} else {
			sig.LTV, _ = revocation.LTV(ctx, chain, anchor, signedAt, pool)
		}
	} else if anchor == 0 {
		sig.LTV = true // the signer's own certificate is trusted directly
	}
	// A timestamped signature is LTV only when its timestamp holds, and,
	// where the profile says so (Rules.LTVIncludesTSA), when the timestamp
	// authority's chain is covered too.
	if tsa.revoked != "" {
		sig.LTV = false
	}
	// tsa.revs are set only for a trusted signature timestamp below its
	// anchor, and only when no certificate of it was revoked by then.
	// tsa.revs looked in the document's evidence first: what is not good
	// from it is not covered.
	if d.opts.Rules().LTVIncludesTSA && sig.LTV && len(tsa.revs) > 0 && !embeddedGood(tsa.revs) {
		sig.LTV, tsa.notLTV = false, true
	}

	var report *changes.Report
	var changesErr error
	if f.Coverage == pdfsig.CoveragePartial || d.policy.MDP > 0 {
		rep, err := changes.Classify(d.r, d.size, f.End, d.policy)
		report, changesErr = &rep, err
		sig.Changes = rep.Changes
	}

	sig.Checks = d.checks(sig, ir, leaf, tsSource, tsa, report, changesErr, chain, revs)
	sig.Status = Valid
	for _, c := range sig.Checks {
		if c.State == Fail {
			sig.Status = Invalid
			break
		}
		if c.State == Warn {
			sig.Status = Unknown
		}
	}
	return sig
}

// claimedTime is the signing time the signer claims: the CMS signingTime
// attribute, else the signature dictionary's /M.
func claimedTime(ir integrity.Result, v pdf.Value) *time.Time {
	if ir.SigningTime != nil {
		return ir.SigningTime
	}
	if t, ok := pdfwrite.ParseDate(v.Key("M").Text()); ok {
		return &t
	}
	return nil
}

var checkLabels = map[string]string{
	"integrity":  "Document integrity",
	"identity":   "Signer's identity",
	"usage":      "Certificate usage",
	"timestamp":  "Signing time",
	"revocation": "Revocation",
	"changes":    "Changes after signing",
	"ltv":        "Long-term validation",
	"qualified":  "Qualification",
	"algorithms": "Algorithms",
	"format":     "Signature format",
}

func (d *document) checks(sig Signature, ir integrity.Result, leaf *x509.Certificate, tsSource trust.Source, tsa tsaFacts, report *changes.Report, changesErr error, chain []*x509.Certificate, revs []revocation.Result) []Check {
	var out []Check
	add := func(id, state, detail string) {
		out = append(out, Check{ID: id, Label: checkLabels[id], State: state, Detail: detail})
	}
	name := "the signer"
	if leaf != nil {
		name = eutl.DisplayName(leaf)
	}

	// Integrity.
	switch ir.Kind {
	case integrity.OK:
		detail := "The document has not been modified since this signature was applied."
		if sig.Coverage == pdfsig.CoveragePartial {
			detail = "The signed version of the document has not been modified. Later revisions were added after this signature."
		}
		add("integrity", Pass, detail)
	case integrity.Digest:
		add("integrity", Fail, "The document has been altered or corrupted since it was signed.")
	case integrity.Signature:
		add("integrity", Fail, "The signature value does not match the signed content: the signature is corrupt or forged.")
	case integrity.Binding:
		add("integrity", Fail, "The signature names a different certificate than the one it carries.")
	case integrity.ByteRange:
		add("integrity", Fail, "The signature does not cover the document properly ("+ir.Detail+").")
	case integrity.Malformed:
		add("integrity", Fail, "The signature is not well formed ("+ir.Detail+").")
	case integrity.Unsupported:
		// Not evidence of tampering: the result is unknown, not invalid.
		add("integrity", Warn, "The signature uses an algorithm this app cannot check ("+ir.Detail+"), so whether the document changed since it was signed is unknown.")
	default:
		add("integrity", Fail, "The signature could not be read ("+ir.Detail+").")
	}

	// Identity, at the validation time.
	at := sig.ValidationTime.Local().Format("2 Jan 2006 15:04")
	switch {
	case leaf == nil && ir.Kind == integrity.Unsupported:
		add("identity", Warn, "The signer's certificate could not be identified ("+ir.Detail+").")
	case leaf == nil:
		add("identity", Fail, "The signature does not contain the signer's certificate.")
	case ir.SigningTime != nil && integrity.OutsideValidity(leaf, *ir.SigningTime):
		add("identity", Fail, fmt.Sprintf("%s's certificate was not valid at the signing time the signature claims (%s).", name, ir.SigningTime.Local().Format("2 Jan 2006 15:04")))
	case sig.Trust != nil && sig.Trust.Kind == trust.SourceEUTL:
		add("identity", Pass, fmt.Sprintf("%s's certificate chains to %s on the EU trusted lists.", name, sig.Trust.Detail))
	case sig.Trust != nil:
		add("identity", Pass, fmt.Sprintf("%s's certificate chains to %s, which you trust manually.", name, sig.Trust.Detail))
	case sig.ValidationTime.Before(leaf.NotBefore) || sig.ValidationTime.After(leaf.NotAfter):
		if sig.ValidationTimeSource == TimeCurrent {
			add("identity", Warn, fmt.Sprintf("%s's certificate is not valid now (it expired on %s), and no trusted timestamp proves the signature was made earlier.", name, leaf.NotAfter.Local().Format("2 Jan 2006")))
		} else {
			add("identity", Fail, fmt.Sprintf("%s's certificate was not valid when the signature was made (%s).", name, at))
		}
	default:
		state, note := d.opts.rule(func(r Rules) string { return r.Untrusted })
		add("identity", state, fmt.Sprintf("%s's certificate does not chain to the EU trusted lists or to a certificate you trust (checked as of %s). The signer's identity is unknown.", name, at)+note)
	}

	// Key usage (only reported when it does not allow signing).
	if leaf != nil && !sig.DocTimestamp {
		if problem := UsageProblem(leaf); problem != "" {
			add("usage", Warn, "The signer's certificate is not meant for signing documents: "+problem+".")
		}
	}

	// Cryptographic constraints (ETSI TS 119 312).
	if len(ir.Weak) > 0 {
		state, note := d.opts.rule(func(r Rules) string { return r.WeakAlgorithms })
		add("algorithms", state, "The cryptography is weaker than current requirements: "+strings.Join(ir.Weak, "; ")+"."+note)
	}
	// PAdES baseline (ETSI EN 319 142-1) for ETSI.CAdES.detached.
	if len(ir.Deviations) > 0 {
		state, note := d.opts.rule(func(r Rules) string { return r.FormatDeviation })
		add("format", state, "The signature departs from the PAdES baseline: "+strings.Join(ir.Deviations, "; ")+"."+note)
	}

	// Timestamp.
	switch ts := sig.Timestamp; {
	case ir.TSKind == integrity.TSUnsupported:
		add("timestamp", Warn, "The embedded timestamp uses an algorithm this app cannot check ("+ir.TSDetail+").")
	case ir.TSKind == integrity.TSFormat:
		add("timestamp", Fail, "The embedded timestamp is not a valid timestamp token ("+ir.TSDetail+").")
	case ir.TSKind == integrity.TSBinding:
		add("timestamp", Fail, "The embedded timestamp names a different certificate than the one it carries.")
	case ir.TSKind != integrity.TSNone && ir.TSKind != integrity.TSOK:
		add("timestamp", Fail, "The embedded timestamp is broken: it does not verify or is for other data.")
	case ts != nil && tsa.revoked != "":
		add("timestamp", Fail, tsa.revoked)
	case ts != nil && ts.Trusted:
		via := ""
		switch {
		case ts.Qualified:
			via = ", a qualified timestamp service on the EU trusted lists (" + ts.Service + ")"
		case tsSource.Kind == trust.SourceEUTL:
			via = ", whose certificate chains to the EU trusted lists"
		}
		state, detail := Pass, fmt.Sprintf("Timestamped by %s%s.", ts.Authority, via)
		if problem := tsa.revocationProblem(d.fetch != nil); problem != "" {
			st, note := d.opts.rule(func(r Rules) string { return r.TimestampRevocation })
			detail += " " + problem + note
			if st != Info {
				state = st
			}
		}
		add("timestamp", state, detail)
	case ts != nil && tsa.usage != "":
		state, note := d.opts.rule(func(r Rules) string { return r.UntrustedTimestamp })
		add("timestamp", state, fmt.Sprintf("The signature has a timestamp from %s, but that authority's certificate is not meant for timestamps: %s.", ts.Authority, tsa.usage)+note)
	case ts != nil:
		state, note := d.opts.rule(func(r Rules) string { return r.UntrustedTimestamp })
		add("timestamp", state, fmt.Sprintf("The signature has a timestamp from %s, but that timestamp authority is not trusted.", ts.Authority)+note)
	default:
		state, note := d.opts.rule(func(r Rules) string { return r.NoTimestamp })
		detail := "The signing time comes from the clock on the signer's computer; the signature has no timestamp." + note
		if state != Info && note == "" {
			detail = "The signature has no timestamp, and your settings require one. The signing time comes from the clock on the signer's computer."
		}
		add("timestamp", state, detail)
	}

	if notQualified := d.opts.Rules().NotQualified; notQualified != "" && !sig.DocTimestamp {
		switch sig.Qualified.Level {
		case qualified.QES:
			add("qualified", Pass, "A qualified electronic signature (QES).")
		case qualified.QESeal:
			add("qualified", Pass, "A qualified electronic seal (QESeal).")
		default:
			detail := "The signature is not a qualified electronic signature or seal, which the " + ProfileName(d.opts.Profile) + " profile requires."
			if sig.Qualified.Detail != "" {
				detail += " " + sig.Qualified.Detail
			}
			add("qualified", notQualified, detail)
		}
	}

	state, detail := d.revocationCheck(sig, chain, revs)
	add("revocation", state, detail)

	// Changes after signing.
	switch {
	case changesErr != nil:
		// What cannot be analysed cannot be shown to be allowed.
		state := Warn
		if d.policy.MDP > 0 {
			state = Fail
		}
		add("changes", state, "The later revisions could not be analysed: "+changesErr.Error())
	case report == nil:
	case report.Verdict == changes.None:
		add("changes", Pass, "No changes were made after this signature.")
	case report.Verdict == changes.Allowed:
		add("changes", Info, "Later revisions only made changes the signer allowed: "+summary(report.Changes)+".")
	case report.Verdict == changes.Disallowed:
		add("changes", Warn, "The document was changed after this signature: "+summary(report.Changes)+".")
	default:
		add("changes", Fail, "The document was changed in ways the signer did not permit: "+summary(report.Changes)+".")
	}

	switch {
	case sig.LTV:
		add("ltv", Pass, "The signature carries the revocation data needed to validate it after its certificates expire.")
	case sig.Trust == nil:
		add("ltv", Info, "Not checked: the signer's certificate is not trusted.")
	case tsa.notLTV:
		add("ltv", Info, "The signature carries the revocation data for the signer's certificates, but not for its timestamp authority's, which validating it after they expire also needs.")
	default:
		detail := "The signature does not carry all the revocation data needed to validate it after its certificates expire."
		if sig.ExpiresAt != nil {
			detail += " It can be verified until " + sig.ExpiresAt.Local().Format("2 Jan 2006") + "."
		}
		add("ltv", Info, detail)
	}
	return out
}

// revocationCheck sums up the revocation status of the chain below the anchor.
func (d *document) revocationCheck(sig Signature, chain []*x509.Certificate, revs []revocation.Result) (string, string) {
	if sig.Trust == nil {
		return Info, "Not checked: the signer's certificate does not chain to a certificate you trust."
	}
	if len(revs) == 0 {
		return Pass, "The signer's certificate is itself a trust anchor."
	}
	for i, r := range revs {
		if r.Status == revocation.Revoked {
			name, when := eutl.DisplayName(chain[i]), r.RevokedAt.Local().Format("2 Jan 2006 15:04")
			switch {
			case !r.RevokedAt.After(sig.ValidationTime):
				return Fail, fmt.Sprintf("%s's certificate was revoked on %s, before the signature was made.", name, when)
			case sig.ValidationTimeSource == TimeTimestamp:
				return Info, fmt.Sprintf("%s's certificate was revoked on %s, after the signature: the timestamp proves the signature is older.", name, when)
			default:
				return Warn, fmt.Sprintf("%s's certificate was revoked on %s, and no trusted timestamp proves the signature was made before.", name, when)
			}
		}
	}
	switch g := gapsOf(revs, chain, d.fetch != nil); {
	case len(g.unknown) > 0:
		state, note := d.opts.rule(func(r Rules) string { return r.RevocationUnknown })
		return state, fmt.Sprintf("The certificate authority does not know %s's certificate (OCSP status unknown).", strings.Join(g.unknown, ", ")) + note
	case len(g.unavailable) > 0:
		state, note := d.opts.rule(func(r Rules) string { return r.RevocationMissing })
		return state, fmt.Sprintf("Revocation could not be checked for %s: %s.", strings.Join(g.unavailable, ", "), g.why) + note
	}
	ev := revs[0].Evidence
	return Pass, fmt.Sprintf("Not revoked: %s from %s, %s.", strings.ToUpper(ev.Method), ev.Responder, sourceText(ev.Source))
}

func sourceText(s string) string {
	switch s {
	case revocation.SourceCMS:
		return "embedded in the signature"
	case revocation.SourceDSS:
		return "stored in the document"
	}
	return "checked online"
}

// summary lists distinct change labels, disallowed ones first.
func summary(cs []changes.Change) string {
	var bad, ok []string
	for _, c := range cs {
		l := strings.ToLower(c.Label[:1]) + c.Label[1:]
		if c.Allowed {
			if !slices.Contains(ok, l) {
				ok = append(ok, l)
			}
		} else if !slices.Contains(bad, l) {
			bad = append(bad, l)
		}
	}
	all := append(bad, ok...)
	if len(all) > 4 {
		all = append(all[:4], fmt.Sprintf("%d more", len(all)-4))
	}
	return strings.Join(all, "; ")
}

// UsageProblem says why certificate c is not meant for signing documents,
// or "" when it is. It applies the key usages Acrobat accepts: a key usage
// allowing signatures (or none at all), and an extended key usage for
// documents, email or code signing (or none at all). Client authentication
// alone (VPN and device certificates) is not one of them.
func UsageProblem(c *x509.Certificate) string {
	if c.KeyUsage != 0 && c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return "its key usage does not include digital signatures"
	}
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return ""
	}
	for _, e := range c.ExtKeyUsage {
		switch e {
		case x509.ExtKeyUsageAny, x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageCodeSigning:
			return ""
		}
	}
	for _, oid := range c.UnknownExtKeyUsage {
		if _, ok := oidDocSigning[oid.String()]; ok {
			return ""
		}
	}
	return "its extended key usage is for other purposes"
}
