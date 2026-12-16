package x501

import (
	"errors"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
)

func TestNameParseFormatAndEquality(t *testing.T) {
	n1, err := NameFromString(`CN=Example\, Inc.,OU=Security+L=Ghent,O=Example Org,C=BE`)
	if err != nil {
		t.Fatalf("NameFromString: %v", err)
	}
	if n1.Len() != 4 {
		t.Fatalf("Len = %d, want 4", n1.Len())
	}
	cn, err := n1.FirstValueOf("cn")
	if err != nil || cn.String() != "Example, Inc." {
		t.Fatalf("CN = %v, err=%v", cn, err)
	}

	// DER round-trip
	der, err := n1.ToDER()
	if err != nil {
		t.Fatalf("ToDER: %v", err)
	}
	u, err := asn1.FromDERExact(der)
	if err != nil {
		t.Fatalf("FromDERExact: %v", err)
	}
	seq, _ := u.AsSequence()
	n2, err := NameFromASN1(seq)
	if err != nil {
		t.Fatalf("NameFromASN1: %v", err)
	}
	eq, err := n1.Equals(n2)
	if err != nil || !eq {
		t.Fatalf("n1.Equals(n2) = %v, %v", eq, err)
	}

	// Case-insensitive, whitespace-collapsed, reordered multivalued RDN equality
	n3, err := NameFromString(`cn = "example,   inc.", l=GHENT + ou=security, o=EXAMPLE ORG, c=be`)
	if err != nil {
		t.Fatalf("NameFromString n3: %v", err)
	}
	eq, err = n1.Equals(n3)
	if err != nil || !eq {
		t.Fatalf("n1.Equals(n3) = %v, %v", eq, err)
	}
}

func TestStringPrepRFC4518Hardening(t *testing.T) {
	// Sharp-s folds to "ss"
	p1, err := PrepareString(asn1.TagUTF8String, []byte("Straße"), true)
	if err != nil {
		t.Fatalf("PrepareString sharp-s: %v", err)
	}
	p2, err := PrepareString(asn1.TagUTF8String, []byte("STRASSE"), true)
	if err != nil {
		t.Fatalf("PrepareString STRASSE: %v", err)
	}
	if p1 != p2 {
		t.Fatalf("expected %q == %q", p1, p2)
	}

	// Soft hyphen & zero-width space mapped to nothing
	p3, err := PrepareString(asn1.TagUTF8String, []byte("ex\u00ADam\u200Bple"), true)
	if err != nil {
		t.Fatalf("PrepareString invisible: %v", err)
	}
	p4, _ := PrepareString(asn1.TagUTF8String, []byte("example"), true)
	if p3 != p4 {
		t.Fatalf("expected %q == %q", p3, p4)
	}

	// Fullwidth capital letter normalized and folded
	p5, err := PrepareString(asn1.TagUTF8String, []byte("\uFF21\uFF22"), true)
	if err != nil {
		t.Fatalf("PrepareString fullwidth: %v", err)
	}
	p6, _ := PrepareString(asn1.TagUTF8String, []byte("ab"), true)
	if p5 != p6 {
		t.Fatalf("expected %q == %q", p5, p6)
	}

	// Stream-safe cap: > 30 combining marks rejected
	combining := "a" + strings.Repeat("\u0301", 31)
	if _, err := PrepareString(asn1.TagUTF8String, []byte(combining), true); !errors.Is(err, ErrStringPrep) {
		t.Fatalf("expected ErrStringPrep for >30 combining marks, got %v", err)
	}

	// Private-use and replacement char prohibited
	if _, err := PrepareString(asn1.TagUTF8String, []byte("\uE000"), true); !errors.Is(err, ErrStringPrep) {
		t.Fatalf("expected ErrStringPrep for private use char, got %v", err)
	}
	if _, err := PrepareString(asn1.TagUTF8String, []byte("\uFFFD"), true); !errors.Is(err, ErrStringPrep) {
		t.Fatalf("expected ErrStringPrep for replacement char, got %v", err)
	}
}
