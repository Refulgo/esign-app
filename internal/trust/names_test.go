package trust

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestSameName(t *testing.T) {
	c := &x509.Certificate{Subject: pkix.Name{Names: []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{2, 5, 4, 6}, Value: "RO"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "CERTSIGN SA"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "certSIGN Time Stamping Authority 2"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 97}, Value: "VATRO-18288250"},
	}}}
	for _, s := range []string{
		"C=RO, O=CERTSIGN SA, CN=certSIGN Time Stamping Authority 2, OID.2.5.4.97=VATRO-18288250",
		"OID.2.5.4.97=VATRO-18288250, CN=certSIGN Time Stamping Authority 2, O=CERTSIGN SA, C=RO",
	} {
		if !sameName(s, c) {
			t.Errorf("no match: %s", s)
		}
	}
	for _, s := range []string{
		"C=RO, O=CERTSIGN SA, CN=certSIGN Time Stamping Authority 3, OID.2.5.4.97=VATRO-18288250",
		"C=RO, O=CERTSIGN SA, CN=certSIGN Time Stamping Authority 2",
		"X=1",
	} {
		if sameName(s, c) {
			t.Errorf("matched: %s", s)
		}
	}
}
