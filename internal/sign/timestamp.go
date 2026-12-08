package sign

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/integrity"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/trust"
)

// timestampSize is the room first reserved for a document timestamp token:
// the token and its authority's certificates.
const timestampSize = 24 << 10

// Timestamp returns the incremental update adding a document timestamp
// (ETSI.RFC3161, PAdES-LTA) to the document (size bytes of r): an invisible
// field whose value is the authority's token over the whole document as it
// then is. Added after the validation data of earlier signatures, it
// protects that data from the day its own authority's certificate expires
// or is revoked; renewing it before then keeps the signatures verifiable.
//
// It is refused where validation data is (DocMDP P=1, a lock): the
// timestamp would need its own afterwards.
func Timestamp(ctx context.Context, r io.ReaderAt, size int64, tsa *TSA) (tail []byte, info Signed, err error) {
	if tsa == nil {
		return nil, info, errors.New("no timestamp server")
	}
	room := timestampSize
	for range 2 {
		tail, info, err = timestampWith(ctx, r, size, tsa, room)
		var big *tooLarge
		if !errors.As(err, &big) {
			return tail, info, err
		}
		// A token larger than expected: ask again with room for it (a token
		// is no signature by the user's key, so asking twice is harmless).
		room = big.size + 4096
	}
	return nil, info, err
}

type tooLarge struct{ size, room int }

func (e *tooLarge) Error() string {
	return fmt.Sprintf("the timestamp (%d bytes) is larger than the room reserved for it (%d)", e.size, e.room)
}

func timestampWith(ctx context.Context, r io.ReaderAt, size int64, tsa *TSA, room int) (tail []byte, info Signed, err error) {
	u, err := newUpdate(r, size)
	if err != nil {
		return nil, info, err
	}
	fields := pdfsig.ReadWith(u.Reader(), r, size)
	policy := changes.PolicyOf(fields)
	if policy.XFA {
		return nil, info, ErrXFAUpdate
	}
	if !policy.Allows(changes.DSS, "") {
		return nil, info, &Refusal{"A signature of this document allows no changes after it (certified with no changes allowed, or locked): a document timestamp could not get its own validation data."}
	}
	if u.Reader().NumPage() < 1 {
		return nil, info, errors.New("the document has no pages")
	}

	sigRef := u.Add(fmt.Sprintf("<< /Type /DocTimeStamp /Filter /Adobe.PPKLite /SubFilter /ETSI.RFC3161 /ByteRange %s /Contents <%s> >>",
		byteRangeHolder, strings.Repeat("0", 2*room)))
	nf := makeNewFields(u, fields, policy, changes.DocTimestamp, map[string]string{"SigFlags": "3"})
	// Invisible: a zero rectangle on the first page, as Acrobat writes it.
	name, err := nf.add(Box{Page: 1}, &sigRef, "", nil)
	if err != nil {
		return nil, info, err
	}
	// The PAdES extension a document timestamp brings (/Extensions /ESIC).
	if err := declarePAdES(r, u.Reader().Trailer().Key("Root"), nf.root); err != nil {
		return nil, info, err
	}
	if err := nf.finish(); err != nil {
		return nil, info, err
	}
	tail, err = u.Bytes()
	if err != nil {
		return nil, info, err
	}

	content, cAt, err := fillByteRange(r, size, tail, room)
	if err != nil {
		return nil, info, err
	}
	token, at, err := tsa.token(ctx, content)
	if err != nil {
		return nil, info, err
	}
	if len(token) > room {
		return nil, info, &tooLarge{len(token), room}
	}
	info.Field, info.Timestamp = name, &at
	info.Contents = writeContents(tail, cAt, token, room)

	res, err := checkTimestamp(r, size, tail, name)
	if err != nil {
		return nil, info, fmt.Errorf("the timestamped document failed its own check (nothing was saved): %w", err)
	}
	info.TSAChain = res.Timestamp.Certificates
	return tail, info, nil
}

// checkTimestamp validates the new document timestamp with the validator's
// integrity check.
func checkTimestamp(r io.ReaderAt, size int64, tail []byte, field string) (integrity.Result, error) {
	res, err := checkNew(r, size, tail, field)
	switch {
	case err != nil:
		return res, err
	case !res.DocTimestamp:
		return res, errors.New("not read as a document timestamp")
	case res.Kind != integrity.OK:
		return res, fmt.Errorf("%s: %s", res.Kind, res.Detail)
	case res.TSKind != integrity.TSOK || res.Timestamp == nil:
		return res, fmt.Errorf("the timestamp does not verify (%s)", res.TSKind)
	}
	return res, nil
}

// Archived is what ArchiveLTV added.
type Archived struct {
	// Updates are the incremental updates, in order: validation data for
	// the signatures (when any was found), the document timestamp, and
	// validation data for the timestamp (when any was found).
	Updates [][]byte
	// Signatures is what AddValidationData found for each signature.
	Signatures []SigEvidence
	// Timestamp is the document timestamp's evidence: what its authority's
	// chain still lacks (empty when the timestamp is LTV).
	Timestamp SigEvidence
	Time      time.Time
}

// ArchiveLTV adds validation data for every signature of the document,
// then a document timestamp over it, then validation data for that
// timestamp, so it can itself be renewed later (PAdES-LTA). progress is
// told each step ("validation-data", "timestamp").
func ArchiveLTV(ctx context.Context, store *trust.Store, f *revocation.Fetcher, r io.ReaderAt, size int64, tsa *TSA, progress func(string)) (Archived, error) {
	var out Archived
	progress("validation-data")
	dss, found, err := AddValidationData(ctx, store, f, r, size)
	if err != nil {
		return out, err
	}
	out.Signatures = found
	doc, total := r, size
	var all []byte // the updates so far
	add := func(update []byte) {
		if update == nil {
			return
		}
		out.Updates = append(out.Updates, update)
		all = append(all, update...)
		doc, total = pdfwrite.Concat(r, size, all), size+int64(len(all))
	}
	add(dss)

	progress("timestamp")
	tail, info, err := Timestamp(ctx, doc, total, tsa)
	if err != nil {
		return out, err
	}
	add(tail)
	out.Time = *info.Timestamp
	out.Timestamp.Field = info.Field

	progress("validation-data")
	ev := CollectEvidence(ctx, store, f, nil, nil, info.TSAChain)
	out.Timestamp.Missing = ev.Missing
	if len(ev.OCSPs)+len(ev.CRLs) > 0 {
		last, err := AppendDSS(doc, total, VRIEntry{info.Contents, ev})
		if err != nil {
			return out, err
		}
		add(last)
	}
	return out, nil
}
