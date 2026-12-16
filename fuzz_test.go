package pki_test

import (
	"testing"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/pem"
	"github.com/bowerbird-si/laravel-go-pki/x501"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

func FuzzASN1Decode(f *testing.F) {
	f.Add([]byte{0x04, 0x03, 'a', 'b', 'c'})
	f.Add([]byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00})
	f.Add([]byte{0x24, 0x80, 0x04, 0x01, 'A', 0x00, 0x00})
	f.Add([]byte{0x09, 0x03, 0x80, 0xff, 0x03})
	f.Add([]byte{0x17, 0x0d, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'})
	f.Fuzz(func(t *testing.T, data []byte) {
		limits := asn1.Limits{MaxNestingDepth: 64, MaxElements: 4096, MaxLength: 65536}
		u, _, err := asn1.FromDERAt(data, 0, limits)
		if err != nil {
			return
		}
		_, _ = u.ToDER()
	})
}

func FuzzPEMDecode(f *testing.F) {
	f.Add("-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----")
	f.Add("-----BEGIN PUBLIC KEY-----\n\n-----END PUBLIC KEY-----")
	f.Fuzz(func(t *testing.T, input string) {
		lim := pem.Limits{MaxInputBytes: 65536, MaxBlocks: 64}
		if p, err := pem.FromStringWithLimits(input, lim); err == nil {
			_ = p.String()
		}
		if b, err := pem.BundleFromStringWithLimits(input, lim); err == nil {
			_ = b.String()
		}
	})
}

func FuzzDNParse(f *testing.F) {
	f.Add("CN=leaf.example.test,O=Example Org,C=BE")
	f.Add(`CN=Example\, Inc.+OU=Sec,O="Quoted",C=BE`)
	f.Add("2.5.4.3=#0c0474657374")
	f.Fuzz(func(t *testing.T, dn string) {
		if len(dn) > 4096 {
			return
		}
		n, err := x501.NameFromString(dn)
		if err != nil {
			return
		}
		_ = n.String()
		_, _ = n.ToDER()
		_, _ = n.Equals(n)
	})
}

func FuzzCertificateDER(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x09, 0x30, 0x00, 0x30, 0x00, 0x03, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		limits := asn1.Limits{MaxNestingDepth: 64, MaxElements: 4096, MaxLength: 65536}
		cert, err := x509.CertificateFromDERWithLimits(der, limits)
		if err != nil {
			return
		}
		_, _ = cert.ToDER()
		_, _ = cert.IsSelfIssued()
	})
}

func FuzzCSRDER(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		limits := asn1.Limits{MaxNestingDepth: 64, MaxElements: 4096, MaxLength: 65536}
		csr, err := x509.CertificationRequestFromDERWithLimits(der, limits)
		if err != nil {
			return
		}
		_, _ = csr.ToDER()
		_, _ = csr.Verify(nil)
	})
}

func FuzzAttributeCertificateDER(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		limits := asn1.Limits{MaxNestingDepth: 64, MaxElements: 4096, MaxLength: 65536}
		ac, err := x509.AttributeCertificateFromDERWithLimits(der, limits)
		if err != nil {
			return
		}
		_, _ = ac.ToDER()
	})
}

func FuzzPublicKeyInfoDER(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 65536 {
			return
		}
		spki, err := cryptotypes.PublicKeyInfoFromDER(der)
		if err != nil {
			return
		}
		_, _ = spki.ToDER()
		_ = spki.KeyIdentifier()
	})
}
