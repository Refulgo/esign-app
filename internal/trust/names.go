package trust

import (
	"crypto/x509"
	"fmt"
	"sort"
	"strings"
)

// sameName compares a trusted list's X509SubjectName (an RFC 4514-like
// string such as "OID.2.5.4.97=VATRO-1, CN=Name, O=Org, C=RO") with a
// certificate's subject, as sets of attribute OIDs and values.
func sameName(listed string, cert *x509.Certificate) bool {
	want := parseName(listed)
	if len(want) == 0 {
		return false
	}
	var have []string
	for _, n := range cert.Subject.Names {
		have = append(have, n.Type.String()+"="+norm(fmt.Sprint(n.Value)))
	}
	sort.Strings(have)
	return strings.Join(have, ",") == strings.Join(want, ",")
}

var nameOIDs = map[string]string{
	"CN": "2.5.4.3", "SN": "2.5.4.4", "SERIALNUMBER": "2.5.4.5", "C": "2.5.4.6", "L": "2.5.4.7",
	"ST": "2.5.4.8", "S": "2.5.4.8", "STREET": "2.5.4.9", "O": "2.5.4.10", "OU": "2.5.4.11",
	"T": "2.5.4.12", "TITLE": "2.5.4.12", "G": "2.5.4.42", "GIVENNAME": "2.5.4.42",
	"ORGANIZATIONIDENTIFIER": "2.5.4.97", "E": "1.2.840.113549.1.9.1", "EMAILADDRESS": "1.2.840.113549.1.9.1",
	"DC": "0.9.2342.19200300.100.1.25", "UID": "0.9.2342.19200300.100.1.1",
}

func parseName(s string) []string {
	var out []string
	for _, part := range splitUnescaped(s, ',') {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return nil
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		k = strings.TrimPrefix(k, "OID.")
		if oid, ok := nameOIDs[k]; ok {
			k = oid
		} else if strings.Trim(k, "0123456789.") != "" {
			return nil // an attribute we cannot map
		}
		out = append(out, k+"="+norm(strings.ReplaceAll(v, `\`, "")))
	}
	sort.Strings(out)
	return out
}

func splitUnescaped(s string, sep byte) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case sep:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func norm(v string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.Trim(strings.TrimSpace(v), `"`)), " "))
}
