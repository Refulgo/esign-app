// Package sign signs PDF documents: PAdES baseline signatures
// (ETSI.CAdES.detached) appended as an incremental update, optionally
// timestamped (B-T), with validation data added afterwards (B-LT, see
// dss.go). It works on any crypto.Signer, so the same code serves the
// Keychain (tokens included) and .p12 sources, and it asks the signer exactly once
// per signature: a hardware token sees one operation.
package sign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/integrity"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
	pdfrev "github.com/digitorus/pdfsign/revocation"
	"github.com/digitorus/pkcs7"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Identity is who signs: the certificate, the issuer certificates to embed
// (leaf's issuer first, the root optional) and the key, which a source
// opens at signing time.
type Identity struct {
	Cert   *x509.Certificate
	Chain  []*x509.Certificate
	Signer crypto.Signer
}

// Request describes one signature.
type Request struct {
	Identity Identity
	// Field names an existing empty signature field to sign. Empty: a new
	// field on Page (1-based) at Rect, in PDF user space.
	Field string
	Page  int
	Rect  [4]float64

	Reason, Location, Contact string
	// TSA, when set, timestamps the signature (PAdES B-T).
	TSA *TSA
	// Drawing, when set, is the handwritten signature the appearance shows,
	// at DrawingScale of the room it has (pdfwrite.ClampScale).
	Drawing      *pdfwrite.Drawing
	DrawingScale float64
	// Boxes are empty signature fields for other signers, added in the
	// same update so this signature covers them.
	Boxes []Box
	// Auto, when set and neither Field nor Page is, places the signature
	// (signing several documents).
	Auto *Placement
	// Certify, when 1–3, makes this a certification signature with that
	// DocMDP permission: 1 no changes, 2 form filling and signing, 3 also
	// comments. It must be the document's first signature.
	Certify int
	// Lock locks the document after this signature, as Acrobat's "Lock
	// document after signing" does: a FieldMDP lock on every field with
	// permission 1, so nothing may change afterwards, other signatures
	// included. For any signature type; implied by Certify 1.
	Lock bool
	// Revocation, when set, is validation data embedded in the signature
	// itself (adbe-revocationInfoArchival) rather than in a later DSS
	// (SignLTV uses it when no later update is allowed).
	Revocation *Evidence
	// RevocationInSignature asks SignLTV to embed the validation data in
	// the signature (Revocation) even when a DSS update could follow it.
	RevocationInSignature bool
	// Initials, when set, initials every other page (see Initials).
	Initials *Initials
	// LockFields are fields this signature locks (FieldMDP Include): the
	// fields filled in so far, so later signers cannot change them. A
	// lock the signed field carries (a box's) is added to them; Lock
	// supersedes both.
	LockFields []string
	// InitialsDrawing, when set and Initials is not, draws the signer's
	// handwritten initials in initials boxes prepared for them in the
	// field signed (else they are typed from the certificate).
	InitialsDrawing *pdfwrite.Drawing
}

// Signed describes the signature written.
type Signed struct {
	Field string // the field signed
	// Contents is the /Contents value: the CMS signature and its zero
	// padding (the DSS VRI key is its SHA-1).
	Contents  []byte
	Timestamp *time.Time // the timestamp's time, when timestamped
	// TSAChain is the timestamp authority's certificate and the others its
	// token carries, signer first.
	TSAChain []*x509.Certificate
}

// Refusal is a reason not to sign the document or not with this identity.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

// ErrEncrypted refuses signing, adding validation data to and timestamping
// encrypted documents: never done, as a signature would have to carry the
// encryption of the document it signs.
var ErrEncrypted = &Refusal{"Encrypted documents can't be signed. Remove the protection in a copy (with the permissions password) to sign it."}

// newUpdate is pdfwrite.NewUpdate, with ErrEncrypted for an encrypted
// document and other errors explained.
func newUpdate(r io.ReaderAt, size int64) (*pdfwrite.Update, error) {
	u, err := pdfwrite.NewUpdate(r, size)
	switch {
	case errors.Is(err, pdfwrite.ErrEncrypted):
		return nil, ErrEncrypted
	case err != nil:
		return nil, fmt.Errorf("the document cannot be updated: %w", err)
	}
	return u, nil
}

// Usable says why cert cannot sign at now, or nil: the rules Sign
// applies, for listing identities.
func Usable(cert *x509.Certificate, now time.Time) *Refusal {
	if integrity.OutsideValidity(cert, now) {
		return &Refusal{fmt.Sprintf("The certificate is not valid now (valid %s to %s).", cert.NotBefore.Format("2 Jan 2006"), cert.NotAfter.Format("2 Jan 2006"))}
	}
	if problem := validate.UsageProblem(cert); problem != "" {
		return &Refusal{"The certificate is not meant for signing documents: " + problem + "."}
	}
	return nil
}

// ForDocuments reports whether cert is meant for signing documents at all:
// not a certificate authority's, and with key usages that allow it. The
// Keychain also holds identities for VPNs, device management, Wi-Fi or TLS
// inspection, which Acrobat leaves out of its list, as the signing dialog
// does. (An expired signing certificate still is one: it is listed, with
// why it cannot sign.)
func ForDocuments(cert *x509.Certificate) bool {
	return !cert.IsCA && validate.UsageProblem(cert) == ""
}

// Sign returns the incremental update that signs the document (size bytes
// read from r) as req describes. The update is checked with the
// validator's integrity check before it is returned.
func Sign(ctx context.Context, r io.ReaderAt, size int64, req Request) (tail []byte, info Signed, err error) {
	now := time.Now()
	id := req.Identity
	if id.Cert == nil || id.Signer == nil {
		return nil, info, errors.New("no signing identity")
	}
	if r := Usable(id.Cert, now); r != nil {
		return nil, info, r
	}
	if in := req.Initials; in != nil && in.blank(id.Cert) {
		return nil, info, &Refusal{"Your initials cannot be read from your certificate: draw them in Settings › Signing, or sign without initials."}
	}

	u, err := newUpdate(r, size)
	if err != nil {
		return nil, info, err
	}
	fields := pdfsig.ReadWith(u.Reader(), r, size)
	policy := changes.PolicyOf(fields)
	if !policy.Allows(changes.Signature, "") {
		if slices.ContainsFunc(fields, func(f pdfsig.Field) bool { return f.Signed && f.MDP == 1 }) {
			return nil, info, &Refusal{"The document is certified with no changes allowed: signing it would invalidate the certification."}
		}
		return nil, info, &Refusal{"The document was locked by its last signer: signing it would invalidate that signature."}
	}
	if req.Certify != 0 && slices.ContainsFunc(fields, func(f pdfsig.Field) bool { return f.Signed }) {
		return nil, info, &Refusal{"The document is already signed: a certification must be its first signature."}
	}
	if req.Certify < 0 || req.Certify > 3 {
		return nil, info, fmt.Errorf("no DocMDP permission %d", req.Certify)
	}
	form := xfa.DetectDynamic(u.Reader())
	if form != nil {
		if req.Auto != nil {
			// Signing several documents: an XFA form's one page takes no
			// initials.
			req.Initials = nil
		}
		// Its fields are its data's, which the next signer fills in and
		// FieldMDP does not cover.
		req.LockFields = nil
		if err := xfaRefusal(req); err != nil {
			return nil, info, err
		}
		if p := form.Unshown(); p != "" {
			return nil, info, UnshownXFA(p)
		}
	}
	target, err := req.place(u.Reader(), fields, form != nil)
	if err != nil {
		return nil, info, err
	}

	// The signature dictionary, with placeholders filled in below.
	sigSize := contentsSize(id, req.TSA != nil, req.Revocation)
	root := u.Reader().Trailer().Key("Root")
	nf := makeNewFields(u, fields, policy, changes.FormField, map[string]string{"SigFlags": "3"})
	mine := []pdfsig.PageRect{{Page: req.Page, Rect: req.Rect}}
	if req.Initials != nil {
		mine = append(mine, req.Initials.Boxes...)
	}
	nf.reserve(req.Boxes, mine...)
	// The signer's initials: in the boxes prepared for them in the field
	// signed (drawn whether they asked for initials or not), else where
	// they asked for them.
	var own *kids
	var prepared contentFunc
	if target != nil && len(target.Prepared) > 0 {
		in := req.Initials
		if in == nil {
			in = &Initials{Drawing: req.InitialsDrawing}
		}
		if in.blank(id.Cert) {
			return nil, info, &Refusal{"The field has boxes for your initials, which cannot be read from your certificate: draw them in Settings › Signing."}
		}
		prepared = in.content(id.Cert)
	} else {
		page := req.Page
		if target != nil {
			page = target.Page
		}
		own = nf.initialsKids(req.Initials, page, id.Cert)
	}
	initialled := prepared != nil || (own != nil && len(own.at) > 0)

	lock := req.fieldLock(target)
	// Both written once the fields added with it are named: a lock of
	// every field but the signature fields leaves the boxes' out, and the
	// signer's initials field is locked.
	sigRef := u.Add("null")
	// The field's own lock dictionary, as Acrobat writes it with the
	// signature's FieldMDP reference.
	var lockRef string
	var lockPtr pdf.Ptr
	if lock != nil || initialled {
		lockPtr = u.Add("null")
		lockRef = pdfwrite.Ref(lockPtr)
	}
	ap := appearanceLines(id.Cert, now, req)
	var packets []xfa.Packet // kept to check the signed copy; the form is let go
	if form != nil {
		if err := nf.drawXFA(form, fields); err != nil {
			return nil, info, fmt.Errorf("drawing the XFA form: %w", err)
		}
		packets = form.Packets
	}
	if req.Field != "" {
		if target == nil {
			return nil, info, fmt.Errorf("no signature field named %q", req.Field)
		}
		f := *target
		if f.Signed {
			return nil, info, &Refusal{fmt.Sprintf("The field “%s” is already signed.", f.Label())}
		}
		if lockedBy(fields, f.Name) {
			return nil, info, &Refusal{fmt.Sprintf("The field “%s” is locked by an earlier signature.", f.Label())}
		}
		if f.Listed() {
			if err := nf.fill(f, sigRef, lockRef, ap.content); err != nil {
				return nil, info, err
			}
		}
		if packets != nil {
			// The form's other fields are listed with the first signature.
			target := ""
			if !f.Listed() {
				target = f.Name
			}
			if err := nf.addXFA(fields, target, sigRef, ap.content); err != nil {
				return nil, info, err
			}
		} else if !f.Listed() {
			return nil, info, fmt.Errorf("the signature field %q is not in the document's form", f.Name)
		}
		info.Field = f.Name
	} else {
		name, err := nf.add(Box{Page: req.Page, Rect: req.Rect}, &sigRef, lockRef, ap.content)
		if err != nil {
			return nil, info, err
		}
		info.Field = name
	}
	initials := ""
	if prepared != nil {
		if err := nf.fillPrepared(*target, prepared); err != nil {
			return nil, info, err
		}
		initials = target.Initials
	} else if initials, err = nf.addInitials(info.Field, own, true); err != nil {
		return nil, info, err
	}
	if err := nf.addBoxes(req.Boxes); err != nil {
		return nil, info, err
	}
	if err := nf.exceptNewBoxes(fields, info.Field); err != nil {
		return nil, info, err
	}
	lock = lockAlso(exceptAdded(lock, nf.added), initials)
	u.Set(sigRef, sigDict(id.Cert, now, req, lock, root.GetPtr(), sigSize))
	if lock != nil {
		u.Set(lockPtr, lockDict(lock))
		if err := nf.readOnly(lock); err != nil {
			return nil, info, err
		}
	}
	if req.Certify != 0 {
		// The catalog names the certification signature.
		perms, err := u.DictWith(root, "Perms", map[string]string{"DocMDP": pdfwrite.Ref(sigRef)})
		if err != nil {
			return nil, info, err
		}
		if perms != "" {
			nf.root["Perms"] = perms
		}
	}
	if err := nf.finish(); err != nil {
		return nil, info, err
	}

	tail, err = u.Bytes()
	if err != nil {
		return nil, info, err
	}
	cms, ts, err := signTail(ctx, r, size, tail, id, req.TSA, req.Revocation, sigSize)
	if err != nil {
		return nil, info, err
	}
	info.Contents, info.Timestamp = cms, ts
	res, err := selfCheck(r, size, tail, info.Field, id.Cert, req.TSA != nil)
	if err != nil {
		return nil, info, fmt.Errorf("the signed document failed its own check (nothing was saved): %w", err)
	}
	if res.Timestamp != nil {
		info.TSAChain = res.Timestamp.Certificates
	}
	if packets != nil {
		if err := xfaIntact(r, size, tail, packets); err != nil {
			return nil, info, fmt.Errorf("the signed document failed its own check (nothing was saved): %w", err)
		}
	}
	return tail, info, nil
}

// Placeholders, found again in the serialized update and filled in.
const byteRangeHolder = "[0 0000000000 0000000000 0000000000]"

// contentsSize is the room reserved for the CMS signature, in bytes: the
// certificates, the signature value, a timestamp token and slack. Too
// small is an error, never a second signature.
func contentsSize(id Identity, timestamped bool, rev *Evidence) int {
	n := 4096 + len(id.Cert.Raw)
	if rev != nil {
		for _, b := range slices.Concat(rev.OCSPs, rev.CRLs) {
			n += len(b) + 16
		}
	}
	for _, c := range id.Chain {
		n += len(c.Raw)
	}
	switch k := id.Cert.PublicKey.(type) {
	case *rsa.PublicKey:
		n += k.Size()
	case *ecdsa.PublicKey:
		n += 2*((k.Curve.Params().BitSize+7)/8) + 16
	default:
		n += 1024
	}
	if timestamped {
		n += 16 << 10 // a token with its authority's certificates
	}
	return n
}

// locks reports whether the signature writes a FieldMDP lock: a
// certification with no changes allowed already forbids everything.
func (req Request) locks() bool { return req.Lock && req.Certify != 1 }

// fieldLock is the FieldMDP lock the signature writes in target (nil for
// a new field): Lock's, else the field's own lock with LockFields added,
// else LockFields; nil for none.
func (req Request) fieldLock(target *pdfsig.Field) *pdfsig.Lock {
	if req.locks() {
		return &pdfsig.Lock{Action: "All", P: 1}
	}
	var l *pdfsig.Lock
	if target != nil && target.FieldLock != nil {
		c := *target.FieldLock
		c.Fields = slices.Clone(c.Fields)
		l = &c
	}
	if len(req.LockFields) == 0 {
		return l
	}
	switch {
	case l == nil:
		l = &pdfsig.Lock{Action: "Include", Fields: slices.Clone(req.LockFields)}
	case l.Action == "Include":
		for _, f := range req.LockFields {
			if !slices.Contains(l.Fields, f) {
				l.Fields = append(l.Fields, f)
			}
		}
	case l.Action == "Exclude":
		// The fields filled in are locked too: no longer excepted.
		l.Fields = slices.DeleteFunc(l.Fields, func(f string) bool { return slices.Contains(req.LockFields, f) })
	}
	return l
}

// lockAlso is lock covering the field named name too (the signer's
// initials), "" for none.
func lockAlso(lock *pdfsig.Lock, name string) *pdfsig.Lock {
	if name == "" || lock.Locks(name) {
		return lock
	}
	if lock == nil {
		return &pdfsig.Lock{Action: "Include", Fields: []string{name}}
	}
	l := *lock
	if l.Action == "Include" {
		l.Fields = append(slices.Clone(l.Fields), name)
	} else { // Exclude listing it
		l.Fields = slices.DeleteFunc(slices.Clone(l.Fields), func(f string) bool { return f == name })
	}
	return &l
}

// fieldNamed is the field of fields named name, or nil (none, or name "").
func fieldNamed(fields []pdfsig.Field, name string) *pdfsig.Field {
	if i := slices.IndexFunc(fields, func(f pdfsig.Field) bool { return f.Name == name }); name != "" && i >= 0 {
		return &fields[i]
	}
	return nil
}

// place resolves where req signs among the document's fields (form: a
// dynamic XFA form): Auto's choice when it is set and nothing else is, and
// the existing field signed, nil for a new one.
func (req *Request) place(rdr *pdf.Reader, fields []pdfsig.Field, form bool) (*pdfsig.Field, error) {
	var err error
	if req.Auto != nil && req.Field == "" {
		switch {
		case form:
			req.Field, err = firstEmptyXFA(fields)
		case req.Page == 0:
			req.Field, req.Page, req.Rect, err = req.Auto.place(rdr, fields)
		}
		if err != nil {
			return nil, err
		}
	}
	return fieldNamed(fields, req.Field), nil
}

// inspect reads what SignLTV must know before req signs the size bytes of
// r: whether the signature allows no change after it (a certification
// allowing none, or a lock with permission 1: Lock, or the field's own,
// Request.fieldLock), and whether the document is a dynamic XFA form.
func inspect(r io.ReaderAt, size int64, req Request) (final, form bool) {
	rdr, err := pdfread.Reader(r, size)
	if err != nil {
		return req.Lock || req.Certify == 1, false // Sign says why
	}
	form = xfa.DetectDynamic(rdr) != nil
	target, _ := req.place(rdr, pdfsig.ReadWith(rdr, r, size), form)
	l := req.fieldLock(target)
	return req.Certify == 1 || (l != nil && l.P == 1), form
}

func sigDict(cert *x509.Certificate, now time.Time, req Request, lock *pdfsig.Lock, root pdf.Ptr, size int) string {
	var b strings.Builder
	b.WriteString("<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached")
	fmt.Fprintf(&b, " /M %s", pdfwrite.Text(pdfwrite.Date(now)))
	if name := cert.Subject.CommonName; name != "" {
		b.WriteString(" /Name " + pdfwrite.Text(name))
	}
	for _, kv := range [][2]string{{"Reason", req.Reason}, {"Location", req.Location}, {"ContactInfo", req.Contact}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, " /%s %s", kv[0], pdfwrite.Text(kv[1]))
		}
	}
	var refs []string
	if req.Certify != 0 {
		refs = append(refs, fmt.Sprintf("<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P %d /V /1.2 >> >>", req.Certify))
	}
	if lock != nil {
		refs = append(refs, "<< /Type /SigRef /TransformMethod /FieldMDP /TransformParams << /Type /TransformParams "+lockEntries(lock)+" /V /1.2 >> /Data "+pdfwrite.Ref(root)+" >>")
	}
	if len(refs) > 0 {
		b.WriteString(" /Reference [" + strings.Join(refs, " ") + "]")
	}
	fmt.Fprintf(&b, " /ByteRange %s /Contents <%s> >>", byteRangeHolder, strings.Repeat("0", 2*size))
	return b.String()
}

// signTail fills the byte range, signs the bytes outside the /Contents
// gap (one call to the signer), timestamps the signature when asked and
// writes the CMS into the gap.
func signTail(ctx context.Context, r io.ReaderAt, size int64, tail []byte, id Identity, tsa *TSA, rev *Evidence, sigSize int) ([]byte, *time.Time, error) {
	content, cAt, err := fillByteRange(r, size, tail, sigSize)
	if err != nil {
		return nil, nil, err
	}
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, nil, err
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	ess, err := signingCertificateV2(id.Cert)
	if err != nil {
		return nil, nil, err
	}
	// PAdES: no signing-time attribute; /M carries the claimed time.
	cfg := pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{ess}, SkipSigningTime: true}
	if rev != nil && len(rev.OCSPs)+len(rev.CRLs) > 0 {
		var ria pdfrev.InfoArchival
		for _, o := range rev.OCSPs {
			ria.AddOCSP(o)
		}
		for _, c := range rev.CRLs {
			ria.AddCRL(c)
		}
		cfg.ExtraSignedAttributes = append(cfg.ExtraSignedAttributes, pkcs7.Attribute{Type: revocation.OIDRevocationInfoArchival, Value: ria})
	}
	if err := sd.AddSignerChain(id.Cert, id.Signer, id.Chain, cfg); err != nil {
		return nil, nil, fmt.Errorf("signing: %w", err)
	}
	sd.Detach()

	var tsTime *time.Time
	if tsa != nil {
		si := &sd.GetSignedData().SignerInfos[0]
		token, at, err := tsa.token(ctx, si.EncryptedDigest)
		if err != nil {
			return nil, nil, err
		}
		attr := pkcs7.Attribute{Type: integrity.OIDTimeStampToken, Value: asn1.RawValue{FullBytes: token}}
		if err := si.SetUnauthenticatedAttributes([]pkcs7.Attribute{attr}); err != nil {
			return nil, nil, err
		}
		tsTime = &at
	}
	der, err := sd.Finish()
	if err != nil {
		return nil, nil, err
	}
	if len(der) > sigSize {
		return nil, nil, fmt.Errorf("the signature (%d bytes) is larger than the room reserved for it (%d)", len(der), sigSize)
	}
	return writeContents(tail, cAt, der, sigSize), tsTime, nil
}

// fillByteRange writes the byte range around the /Contents gap of the
// signature (sigSize bytes) the update tail holds, and returns the bytes it
// covers and where the gap's placeholder starts in tail.
func fillByteRange(r io.ReaderAt, size int64, tail []byte, sigSize int) (content []byte, cAt int, err error) {
	brAt := bytes.Index(tail, []byte("/ByteRange "+byteRangeHolder))
	holder := "/Contents <" + strings.Repeat("0", 2*sigSize) + ">"
	cAt = bytes.Index(tail, []byte(holder))
	if brAt < 0 || cAt < 0 {
		return nil, 0, errors.New("signature placeholders not found")
	}
	brAt += len("/ByteRange ")
	gapStart := size + int64(cAt+len("/Contents "))
	gapEnd := gapStart + int64(2*sigSize+2)
	total := size + int64(len(tail))
	br := fmt.Sprintf("[0 %d %d %d]", gapStart, gapEnd, total-gapEnd)
	if len(br) > len(byteRangeHolder) {
		return nil, 0, errors.New("the document is too large to sign")
	}
	copy(tail[brAt:], br+strings.Repeat(" ", len(byteRangeHolder)-len(br)))

	doc := pdfwrite.Concat(r, size, tail)
	content = make([]byte, gapStart+(total-gapEnd))
	if _, err := doc.ReadAt(content[:gapStart], 0); err != nil {
		return nil, 0, err
	}
	if _, err := doc.ReadAt(content[gapStart:], gapEnd); err != nil && err != io.EOF {
		return nil, 0, err
	}
	return content, cAt, nil
}

// writeContents writes der into the /Contents gap at cAt and returns the
// gap's value: der and its zero padding.
func writeContents(tail []byte, cAt int, der []byte, sigSize int) []byte {
	copy(tail[cAt+len("/Contents <"):], strings.ToUpper(hex.EncodeToString(der)))
	padded := make([]byte, sigSize)
	copy(padded, der)
	return padded
}

// signingCertificateV2 is the ESS signing-certificate-v2 attribute (RFC
// 5035) binding the signature to the certificate: its SHA-256 (the
// default algorithm, so not encoded) and issuer and serial.
func signingCertificateV2(c *x509.Certificate) (pkcs7.Attribute, error) {
	sum := sha256.Sum256(c.Raw)
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // SigningCertificateV2
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // certs
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // ESSCertIDv2
				b.AddASN1OctetString(sum[:])
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // IssuerSerial
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // GeneralNames
						b.AddASN1(cbasn1.Tag(4).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
							b.AddBytes(c.RawIssuer) // directoryName
						})
					})
					b.AddASN1BigInt(c.SerialNumber)
				})
			})
		})
	})
	der, err := b.Bytes()
	if err != nil {
		return pkcs7.Attribute{}, err
	}
	return pkcs7.Attribute{Type: integrity.OIDSigningCertificateV2, Value: asn1.RawValue{FullBytes: der}}, nil
}

// selfCheck validates the new signature with the validator's integrity
// check: what Refulgo eSign writes, Refulgo eSign must accept.
func selfCheck(r io.ReaderAt, size int64, tail []byte, field string, cert *x509.Certificate, timestamped bool) (integrity.Result, error) {
	res, err := checkNew(r, size, tail, field)
	switch {
	case err != nil:
		return res, err
	case res.Kind != integrity.OK:
		return res, fmt.Errorf("%s: %s", res.Kind, res.Detail)
	case !res.Signer.Equal(cert):
		return res, errors.New("the signature names another certificate")
	case timestamped && res.TSKind != integrity.TSOK:
		return res, fmt.Errorf("the timestamp does not verify (%s)", res.TSKind)
	}
	return res, nil
}

// checkNew runs the validator's integrity check on the signed field the
// update tail adds to the document.
func checkNew(r io.ReaderAt, size int64, tail []byte, field string) (integrity.Result, error) {
	doc, total := pdfwrite.Concat(r, size, tail), size+int64(len(tail))
	fields, err := pdfsig.Read(doc, total)
	if err != nil {
		return integrity.Result{}, err
	}
	i := slices.IndexFunc(fields, func(f pdfsig.Field) bool { return f.Name == field && f.Signed })
	if i < 0 {
		return integrity.Result{}, errors.New("the new signature is not found")
	}
	return integrity.Check(fields[i].Value, doc, total), nil
}

func normRect(r [4]float64) [4]float64 {
	return [4]float64{min(r[0], r[2]), min(r[1], r[3]), max(r[0], r[2]), max(r[1], r[3])}
}
