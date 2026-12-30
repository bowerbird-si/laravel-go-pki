package pki_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-pki"
	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/x501"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

func TestCookbookTwoTierCAAndLeaf(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	rootValidity := x509.NewValidity(now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	interValidity := x509.NewValidity(now.Add(-time.Hour), now.Add(180*24*time.Hour))
	leafValidity := x509.NewValidity(now.Add(-time.Hour), now.Add(30*24*time.Hour))

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootPriv, err := cryptotypes.PrivateKeyInfoFromStdlib(rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPub, _ := rootPriv.PublicKeyInfo()

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interPriv, err := cryptotypes.PrivateKeyInfoFromStdlib(interKey)
	if err != nil {
		t.Fatal(err)
	}
	interPub, _ := interPriv.PublicKeyInfo()

	_, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPriv, err := cryptotypes.PrivateKeyInfoFromStdlib(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, _ := leafPriv.PublicKeyInfo()

	rootDN, _ := x501.NameFromString("CN=Example Root CA,O=Example Org,C=BE")
	interDN, _ := x501.NameFromString("CN=Example Issuing CA,O=Example Org,C=BE")
	leafDN, _ := x501.NameFromString("CN=api.example.test,O=Example Org,C=BE")

	zero := 0
	rootCert, err := x509.NewTBSCertificate(rootDN, rootPub, rootDN, rootValidity).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(
			x509.NewBasicConstraints(true, true, nil),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign|x509.KeyUsageCRLSign),
			x509.NewSubjectKeyIdentifier(false, rootPub.KeyIdentifier()),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	interCert, err := x509.NewTBSCertificate(interDN, interPub, rootDN, interValidity).
		WithSerialNumber(big.NewInt(2)).
		WithIssuerCertificate(rootCert).
		WithExtensions(
			x509.NewBasicConstraints(true, true, &zero),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
			x509.NewSubjectKeyIdentifier(false, interPub.KeyIdentifier()),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	eku, err := x509.NewExtendedKeyUsage(false, x509.OIDEKUServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	sanName, err := x509.NewDNSName("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.NewTBSCertificate(leafDN, leafPub, interDN, leafValidity).
		WithSerialNumber(big.NewInt(3)).
		WithIssuerCertificate(interCert).
		WithExtensions(
			x509.NewBasicConstraints(true, false, nil),
			x509.NewKeyUsage(true, x509.KeyUsageDigitalSignature),
			eku,
			x509.NewSubjectAlternativeName(false, x509.NewGeneralNames(sanName)),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), interPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := x509.BuildAllPathsToTarget(rootCert, x509.NewCertificateBundle(leafCert), x509.NewCertificateBundle(rootCert)); !errors.Is(err, x509.ErrPathBuilding) {
		t.Fatalf("expected no path to the unrelated anchor, got %v", err)
	}

	res, err := pki.ValidateTarget(
		leafCert,
		x509.NewCertificateBundle(rootCert),
		x509.NewCertificateBundle(interCert),
		x509.HardenedPathValidationConfig().WithDateTime(now),
	)
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if len(res.Certificates()) != 3 {
		t.Fatalf("expected 3 certificates in path, got %d", len(res.Certificates()))
	}
}

func TestCookbookIssueFromUntrustedCSR(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	validity := x509.NewValidity(now.Add(-time.Hour), now.Add(30*24*time.Hour))

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(caKey)
	caPub, _ := caPriv.PublicKeyInfo()
	caDN, _ := x501.NameFromString("CN=Example Issuing CA,C=BE")
	caCert, err := x509.NewTBSCertificate(caDN, caPub, caDN, validity).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(
			x509.NewBasicConstraints(true, true, nil),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), caPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Untrusted CSR requesting both a SAN and a forbidden BasicConstraints(CA=true).
	_, appKey, _ := ed25519.GenerateKey(rand.Reader)
	appPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(appKey)
	appPub, _ := appPriv.PublicKeyInfo()
	appDN, _ := x501.NameFromString("CN=service.example.test")

	sanName, _ := x509.NewDNSName("service.example.test")
	reqExts := x509.NewExtensions(
		x509.NewSubjectAlternativeName(false, x509.NewGeneralNames(sanName)),
		x509.NewBasicConstraints(true, true, nil),
	)
	cri, err := x509.NewCertificationRequestInfo(appDN, appPub).WithExtensionRequest(reqExts)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := cri.Sign(cryptotypes.Ed25519Alg(), appPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	ok, err := csr.Verify(nil)
	if err != nil || !ok {
		t.Fatalf("CSR proof-of-possession failed: ok=%v err=%v", ok, err)
	}

	// Forbidden CA-privilege extensions are rejected even if listed in allowedExtensionOIDs.
	if _, err := x509.TBSCertificateFromCSR(csr, caCert.TBSCertificate().Subject(), validity, []string{x509.OIDExtBasicConstraints}); !errors.Is(err, x509.ErrForbiddenExtension) {
		t.Fatalf("expected ErrForbiddenExtension for BasicConstraints, got %v", err)
	}

	// Explicitly allow only SubjectAlternativeName; BasicConstraints is silently dropped.
	tbs, err := x509.TBSCertificateFromCSR(csr, caCert.TBSCertificate().Subject(), validity, []string{x509.OIDExtSubjectAltName})
	if err != nil {
		t.Fatalf("TBSCertificateFromCSR: %v", err)
	}
	issued, err := tbs.
		WithSerialNumber(big.NewInt(42)).
		WithIssuerCertificate(caCert).
		WithAdditionalExtensions(
			x509.NewBasicConstraints(true, false, nil),
			x509.NewKeyUsage(true, x509.KeyUsageDigitalSignature),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), caPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bc, ok := issued.TBSCertificate().Extensions().BasicConstraints(); !ok || bc.IsCA() {
		t.Fatal("issued certificate must not be a CA")
	}
}

func TestCookbookNameConstraintsAndPolicies(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	validity := x509.NewValidity(now.Add(-time.Hour), now.Add(24*time.Hour))
	policyOID := "1.3.6.1.4.1.55555.1.1"

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(rootKey)
	rootPub, _ := rootPriv.PublicKeyInfo()

	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(interKey)
	interPub, _ := interPriv.PublicKeyInfo()

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(leafKey)
	leafPub, _ := leafPriv.PublicKeyInfo()

	rootDN, _ := x501.NameFromString("CN=Constrained Root,C=BE")
	interDN, _ := x501.NameFromString("CN=Constrained Intermediate,C=BE")
	leafDN, _ := x501.NameFromString("CN=portal.example.test,C=BE")

	anyPolExt, err := x509.NewCertificatePolicies(false, x509.PolicyInformation{OID: x509.OIDAnyPolicy})
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.NewTBSCertificate(rootDN, rootPub, rootDN, validity).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(
			x509.NewBasicConstraints(true, true, nil),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
			anyPolExt,
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	permDNS, _ := x509.NewDNSName("example.test")
	exclDNS, _ := x509.NewDNSName("forbidden.example.test")
	polExt, err := x509.NewCertificatePolicies(false, x509.PolicyInformation{OID: policyOID})
	if err != nil {
		t.Fatal(err)
	}

	interCert, err := x509.NewTBSCertificate(interDN, interPub, rootDN, validity).
		WithSerialNumber(big.NewInt(2)).
		WithIssuerCertificate(rootCert).
		WithExtensions(
			x509.NewBasicConstraints(true, true, nil),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
			x509.NewNameConstraints(true,
				[]x509.GeneralSubtree{{Base: permDNS}},
				[]x509.GeneralSubtree{{Base: exclDNS}},
			),
			polExt,
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	goodDNS, _ := x509.NewDNSName("portal.example.test")
	goodLeaf, err := x509.NewTBSCertificate(leafDN, leafPub, interDN, validity).
		WithSerialNumber(big.NewInt(3)).
		WithIssuerCertificate(interCert).
		WithExtensions(
			x509.NewSubjectAlternativeName(false, x509.NewGeneralNames(goodDNS)),
			polExt,
		).
		Sign(cryptotypes.ECDSAWithSHA256(), interPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	cfg := x509.HardenedPathValidationConfig().
		WithDateTime(now).
		WithExplicitPolicy(true).
		WithPolicySet(policyOID)
	if _, err := pki.ValidateTarget(goodLeaf, x509.NewCertificateBundle(rootCert), x509.NewCertificateBundle(interCert), cfg); err != nil {
		t.Fatalf("expected valid constrained path, got %v", err)
	}

	badDNS, _ := x509.NewDNSName("forbidden.example.test")
	badLeaf, err := x509.NewTBSCertificate(leafDN, leafPub, interDN, validity).
		WithSerialNumber(big.NewInt(4)).
		WithIssuerCertificate(interCert).
		WithExtensions(
			x509.NewSubjectAlternativeName(false, x509.NewGeneralNames(badDNS)),
			polExt,
		).
		Sign(cryptotypes.ECDSAWithSHA256(), interPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.ValidateTarget(badLeaf, x509.NewCertificateBundle(rootCert), x509.NewCertificateBundle(interCert), cfg); !errors.Is(err, x509.ErrPathValidation) {
		t.Fatalf("expected ErrPathValidation for excluded DNS subtree, got %v", err)
	}
}

func TestCookbookAttributeCertificate(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	validity := x509.NewValidity(now.Add(-time.Hour), now.Add(24*time.Hour))

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(rootKey)
	rootPub, _ := rootPriv.PublicKeyInfo()

	aaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aaPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(aaKey)
	aaPub, _ := aaPriv.PublicKeyInfo()

	holderKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(holderKey)
	holderPub, _ := holderPriv.PublicKeyInfo()

	rootDN, _ := x501.NameFromString("CN=Example Root CA,C=BE")
	aaDN, _ := x501.NameFromString("CN=Example Attribute Authority,C=BE")
	holderDN, _ := x501.NameFromString("CN=alice.example.test,C=BE")

	anyPolExt, err := x509.NewCertificatePolicies(false, x509.PolicyInformation{OID: x509.OIDAnyPolicy})
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.NewTBSCertificate(rootDN, rootPub, rootDN, validity).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(
			x509.NewBasicConstraints(true, true, nil),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
			anyPolExt,
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	aaCert, err := x509.NewTBSCertificate(aaDN, aaPub, rootDN, validity).
		WithSerialNumber(big.NewInt(10)).
		WithIssuerCertificate(rootCert).
		WithExtensions(
			x509.NewBasicConstraints(true, false, nil),
			x509.NewKeyUsage(true, x509.KeyUsageDigitalSignature),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	holderCert, err := x509.NewTBSCertificate(holderDN, holderPub, rootDN, validity).
		WithSerialNumber(big.NewInt(11)).
		WithIssuerCertificate(rootCert).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	holderID, err := x509.IssuerSerialFromCertificate(holderCert)
	if err != nil {
		t.Fatal(err)
	}
	issuerForm, err := x509.V2FormFromDN(aaDN)
	if err != nil {
		t.Fatal(err)
	}
	roleURI, _ := x509.NewURI("urn:example:role:auditor")
	roleURIASN1, _ := roleURI.ToASN1()
	roleAttrType, _ := x501.AttributeTypeFromOID(x509.OIDACRole)
	roleAttrVal, _ := x501.NewAttributeValue(x509.OIDACRole, asn1.NewSequence(
		asn1.NewExplicitlyTagged(1, roleURIASN1),
	))
	roleAttr := x501.NewAttribute(roleAttrType, roleAttrVal)

	acInfo := x509.NewAttributeCertificateInfo(
		&x509.Holder{BaseCertificateID: holderID},
		issuerForm,
		x509.AttCertValidityPeriod{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)},
		roleAttr,
	).WithSerialNumber(big.NewInt(100))

	ac, err := acInfo.Sign(cryptotypes.ECDSAWithSHA256(), aaPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	anchors := x509.NewCertificateBundle(rootCert)
	holderPath, err := x509.BuildCertificationPathToTarget(holderCert, anchors, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerPath, err := x509.BuildCertificationPathToTarget(aaCert, anchors, nil)
	if err != nil {
		t.Fatal(err)
	}

	acCfg := x509.ACValidationConfig{
		HolderPath:                  holderPath,
		IssuerPath:                  issuerPath,
		PathConfig:                  x509.HardenedPathValidationConfig().WithDateTime(now),
		EvaluationTime:              now,
		TrustedAttributeAuthorities: x509.NewCertificateBundle(aaCert),
	}
	if err := x509.ValidateAttributeCertificate(ac, acCfg, nil); err != nil {
		t.Fatalf("ValidateAttributeCertificate: %v", err)
	}
}

func TestCookbookBoundedASN1Decode(t *testing.T) {
	// Reject an untrusted DER payload whose nesting exceeds a tight custom limit.
	var el asn1.Element = asn1.NewInteger(1)
	for range 5 {
		el = asn1.NewSequence(el)
	}
	der, err := el.ToDER()
	if err != nil {
		t.Fatal(err)
	}

	tight := asn1.Limits{
		MaxNestingDepth: 3,
		MaxElements:     128,
		MaxLength:       4096,
	}
	if _, err := asn1.FromDERExactWithLimits(der, tight); !errors.Is(err, asn1.ErrDepthLimit) {
		t.Fatalf("expected ErrDepthLimit, got %v", err)
	}
}
