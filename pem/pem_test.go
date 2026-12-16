package pem

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestPEMRoundTrip(t *testing.T) {
	data := bytes.Repeat([]byte{0x30, 0x82, 0x01, 0x0a}, 20)
	p := New(TypeCertificate, data)

	encoded := p.String()
	if !strings.HasPrefix(encoded, "-----BEGIN CERTIFICATE-----\n") {
		t.Fatalf("unexpected prefix: %q", encoded)
	}
	if !strings.HasSuffix(encoded, "\n-----END CERTIFICATE-----") {
		t.Fatalf("unexpected suffix: %q", encoded)
	}

	decoded, err := FromString(encoded)
	if err != nil {
		t.Fatalf("FromString failed: %v", err)
	}
	if decoded.Type() != TypeCertificate {
		t.Fatalf("type = %q, want %q", decoded.Type(), TypeCertificate)
	}
	if !bytes.Equal(decoded.Data(), data) {
		t.Fatalf("data mismatch")
	}
}

func TestPEMIgnoresPreambleAndCRLF(t *testing.T) {
	input := "Comment line\r\n-----BEGIN PUBLIC KEY-----\r\nAQID\r\n-----END PUBLIC KEY-----\r\nTrailing text"
	p, err := FromString(input)
	if err != nil {
		t.Fatalf("FromString failed: %v", err)
	}
	if p.Type() != TypePublicKey {
		t.Fatalf("type = %q, want %q", p.Type(), TypePublicKey)
	}
	if !bytes.Equal(p.Data(), []byte{1, 2, 3}) {
		t.Fatalf("data = %x, want 010203", p.Data())
	}
}

func TestPEMRejectsUnpaddedAndMalformed(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  error
	}{
		{"empty", "", ErrInvalidPEM},
		{"mismatched labels", "-----BEGIN CERTIFICATE-----\nAQID\n-----END PUBLIC KEY-----", ErrInvalidPEM},
		{"unpadded base64", "-----BEGIN CERTIFICATE-----\nAQI\n-----END CERTIFICATE-----", ErrDecodeBase64},
		{"inline header", "x-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----", ErrInvalidPEM},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := FromString(tc.input)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPEMLinearTimeOnHostileInput(t *testing.T) {
	hostile := strings.Repeat("-----BEGIN CERTIFICATE-----\n\n\n\n", 1000)
	_, err := FromString(hostile)
	if !errors.Is(err, ErrInvalidPEM) {
		t.Fatalf("err = %v, want ErrInvalidPEM", err)
	}
}

func TestPEMBundleRoundTripAndLimits(t *testing.T) {
	p1 := New(TypeCertificate, []byte{1, 2, 3})
	p2 := New(TypePrivateKey, []byte{4, 5, 6})
	bundle := NewBundle(p1).WithPEMs(p2)

	encoded := bundle.String()
	parsed, err := BundleFromString(encoded)
	if err != nil {
		t.Fatalf("BundleFromString failed: %v", err)
	}
	if parsed.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", parsed.Len())
	}
	first, err := parsed.First()
	if err != nil || !first.Equal(p1) {
		t.Fatalf("first mismatch: %v, %v", first, err)
	}
	last, err := parsed.Last()
	if err != nil || !last.Equal(p2) {
		t.Fatalf("last mismatch: %v, %v", last, err)
	}

	_, err = BundleFromStringWithLimits(encoded, Limits{MaxBlocks: 1})
	if !errors.Is(err, ErrBlockLimit) {
		t.Fatalf("err = %v, want ErrBlockLimit", err)
	}
}
