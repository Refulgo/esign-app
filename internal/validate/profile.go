package validate

// Validation profiles: presets that decide how much a missing piece of
// evidence counts against a signature. The zero value of Options.Profile is
// the standard profile, which reports signatures as Acrobat does.
const (
	ProfileStandard = ""
	ProfileLenient  = "lenient"
	ProfileStrict   = "eidas-strict"
)

// Rules are the check states a profile gives to the conditions it decides.
// An empty NotQualified state leaves qualification unchecked.
type Rules struct {
	NoTimestamp        string // the signature has no timestamp
	UntrustedTimestamp string // its timestamp authority is not trusted
	RevocationMissing  string // no revocation answer could be found
	RevocationUnknown  string // the responder does not know the certificate
	Untrusted          string // the chain reaches no trusted certificate
	NotQualified       string // neither QES nor QESeal (strict only)
	// TimestampRevocation: the timestamp authority's certificates have no
	// revocation answer (none found, or the responder does not know them).
	TimestampRevocation string
	WeakAlgorithms      string // SHA-1 or RSA keys under 2048 bits (TS 119 312)
	FormatDeviation     string // a CAdES signature departs from the PAdES baseline
	// LTVIncludesTSA: a timestamped signature is LTV only when the
	// timestamp authority's chain is covered too (PAdES B-LT). Not in the
	// usual checks: a signature with its validation data inside (nothing
	// may follow it) cannot carry the authority's, whose token comes after
	// the signature.
	LTVIncludesTSA bool
}

// ProfileName is a profile's name as the app shows it.
func ProfileName(p string) string {
	switch p {
	case ProfileLenient:
		return "Lenient"
	case ProfileStrict:
		return "eIDAS strict"
	}
	return "Standard"
}

// Rules returns the states of the options' profile.
func (o Options) Rules() Rules {
	switch o.Profile {
	case ProfileLenient:
		return Rules{NoTimestamp: Info, UntrustedTimestamp: Info, RevocationMissing: Info, RevocationUnknown: Info, Untrusted: Warn,
			TimestampRevocation: Info, WeakAlgorithms: Info, FormatDeviation: Info}
	case ProfileStrict:
		return Rules{NoTimestamp: Warn, UntrustedTimestamp: Warn, RevocationMissing: Warn, RevocationUnknown: Fail, Untrusted: Fail, NotQualified: Warn,
			TimestampRevocation: Warn, WeakAlgorithms: Warn, FormatDeviation: Warn, LTVIncludesTSA: true}
	}
	// Standard: what the usual checks show. They accept SHA-1, short keys,
	// CAdES signatures outside the baseline and timestamps without
	// revocation data for their authority, so those are only noted.
	r := Rules{NoTimestamp: Info, UntrustedTimestamp: Warn, RevocationMissing: Info, RevocationUnknown: Warn, Untrusted: Warn,
		TimestampRevocation: Info, WeakAlgorithms: Info, FormatDeviation: Info}
	if o.RequireTimestamp {
		r.NoTimestamp = Warn
	}
	return r
}

// rule is the state the profile gives a condition (pick reads it from
// Rules), and a note for the check's detail when it differs from the
// standard profile's ("" otherwise).
func (o Options) rule(pick func(Rules) string) (state, note string) {
	state = pick(o.Rules())
	if o.Profile != ProfileStandard && state != pick(Options{}.Rules()) {
		note = " (" + ProfileName(o.Profile) + " profile)"
	}
	return state, note
}
