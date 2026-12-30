package x509

import (
	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/x501"
	"testing"
)

func TestConstrainedNameSyntax(t *testing.T) {
	for _, p := range [][2]string{{"admin.example.test.", "example.test"}, {"*.example.test.", "example.test"}, {"a.example.test", "example.test."}} {
		if _, err := intersectsDNSConstraint(p[1], p[0]); err == nil {
			t.Error(p)
		}
	}
	if _, err := matchesEmailConstraint("evil.test", "a@evil.test."); err == nil {
		t.Error("email")
	}
	if _, err := matchesURIConstraint("evil.test", `https://evil.test\x`); err == nil {
		t.Error("URI")
	}
}

func TestSubtreeAndTargetNames(t *testing.T) {
	email, _ := NewRFC822Name("example.test")
	a, _ := NewOtherName("1.2.3", asn1.NewInteger(1))
	b, _ := NewOtherName("1.2.3", asn1.NewInteger(2))
	for _, name := range []*GeneralName{email, a} {
		seq, err := (GeneralSubtree{Base: name}).ToASN1()
		if err != nil {
			t.Fatal(err)
		}
		got, err := generalSubtreeFromASN1(seq)
		if err != nil || got.Max != nil || got.Min != 0 || !sameTargetName(name, got.Base) {
			t.Fatalf("subtree: %v", err)
		}
	}
	cfg := []Target{{Name: a}}
	if matchesAnyTargetGroup(NewTargetInformation(true), cfg) || matchesAnyTargetGroup(NewTargetInformation(true, []Target{{Name: b}}), cfg) || !matchesAnyTargetGroup(NewTargetInformation(true, cfg), cfg) {
		t.Error("target identity")
	}
}

func TestRequestAttributes(t *testing.T) {
	typ, _ := x501.AttributeTypeFromOID(OIDExtensionRequest)
	for _, el := range []asn1.Element{asn1.NewSequence(), asn1.NewInteger(1)} {
		v, err := x501.NewAttributeValue(OIDExtensionRequest, el)
		if err != nil {
			t.Fatal(err)
		}
		info := CertificationRequestInfo{attributes: []*x501.Attribute{x501.NewAttribute(typ, v)}}
		if _, err := info.ExtensionRequest(); err == nil || err.Error() == ErrInvalidCSR.Error() {
			t.Fatal("extensionRequest value")
		}
	}
	if len(ForbiddenCSRExtensions) != 12 {
		t.Fatal("issuer extensions")
	}
}

func TestPolicyMappingBudget(t *testing.T) {
	work := &policyWork{steps: MaxPolicySteps}
	tree := initialPolicyTree(work)
	if _, err := tree.processMappings(1, 0, nil, &PolicyMappingsExtension{mappings: []PolicyMapping{{}}}); err == nil {
		t.Fatal("mapping budget")
	}
}
