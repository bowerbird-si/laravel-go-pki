package x509

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"net/netip"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/pem"
	"github.com/bowerbird-si/laravel-go-pki/x501"
)

func mustDN(t *testing.T, s string) *x501.Name {
	t.Helper()
	n, err := x501.NameFromString(s)
	if err != nil {
		t.Fatalf("NameFromString(%q): %v", s, err)
	}
	return n
}

func genECKey(t *testing.T) (*cryptotypes.PrivateKeyInfo, *cryptotypes.PublicKeyInfo) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	priv, err := cryptotypes.PrivateKeyInfoFromStdlib(k)
	if err != nil {
		t.Fatalf("PrivateKeyInfoFromStdlib: %v", err)
	}
	pub, err := priv.PublicKeyInfo()
	if err != nil {
		t.Fatalf("PublicKeyInfo: %v", err)
	}
	return priv, pub
}

func TestEndToEndChainBuildAndValidate(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	val := NewValidity(now.Add(-time.Hour), now.Add(24*time.Hour))

	rootPriv, rootPub := genECKey(t)
	interPriv, interPub := genECKey(t)
	_, edPrivRaw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	leafPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(edPrivRaw)
	leafPub, _ := leafPriv.PublicKeyInfo()

	rootDN := mustDN(t, "CN=Example Synthetic Root CA,O=Example Test,C=BE")
	interDN := mustDN(t, "CN=Example Synthetic Intermediate CA,O=Example Test,C=BE")
	leafDN := mustDN(t, "CN=app.example.test,O=Example Test,C=BE")

	pl1 := 1
	rootCert, err := NewTBSCertificate(rootDN, rootPub, rootDN, val).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(
			NewBasicConstraints(true, true, &pl1),
			NewKeyUsage(true, KeyUsageKeyCertSign|KeyUsageCRLSign),
			NewSubjectKeyIdentifier(false, rootPub.KeyIdentifier()),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatalf("sign root: %v", err)
	}

	pl0 := 0
	interCert, err := NewTBSCertificate(interDN, interPub, rootDN, val).
		WithSerialNumber(big.NewInt(2)).
		WithIssuerCertificate(rootCert).
		WithAdditionalExtensions(
			NewBasicConstraints(true, true, &pl0),
			NewKeyUsage(true, KeyUsageKeyCertSign),
			NewSubjectKeyIdentifier(false, interPub.KeyIdentifier()),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatalf("sign intermediate: %v", err)
	}

	dnsSAN, _ := NewDNSName("app.example.test")
	leafCert, err := NewTBSCertificate(leafDN, leafPub, interDN, val).
		WithSerialNumber(big.NewInt(3)).
		WithIssuerCertificate(interCert).
		WithAdditionalExtensions(
			NewBasicConstraints(true, false, nil),
			NewKeyUsage(true, KeyUsageDigitalSignature),
			NewSubjectKeyIdentifier(false, leafPub.KeyIdentifier()),
			NewSubjectAlternativeName(false, NewGeneralNames(dnsSAN)),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), interPriv, nil)
	if err != nil {
		t.Fatalf("sign leaf: %v", err)
	}

	// PEM round-trip check
	leafPEM, err := leafCert.ToPEM()
	if err != nil {
		t.Fatalf("leaf ToPEM: %v", err)
	}
	parsedPEM, err := pem.FromString(leafPEM.String())
	if err != nil {
		t.Fatalf("pem.FromString: %v", err)
	}
	parsedLeaf, err := CertificateFromPEM(parsedPEM)
	if err != nil {
		t.Fatalf("CertificateFromPEM: %v", err)
	}
	if !parsedLeaf.Equals(leafCert) {
		t.Fatalf("PEM round-trip DER mismatch")
	}

	// Build path from trust anchors + intermediates to target
	path, err := BuildCertificationPathToTarget(
		parsedLeaf,
		NewCertificateBundle(rootCert),
		NewCertificateBundle(interCert),
	)
	if err != nil {
		t.Fatalf("BuildCertificationPathToTarget: %v", err)
	}
	if path.Len() != 3 {
		t.Fatalf("path.Len() = %d, want 3", path.Len())
	}

	cfg := HardenedPathValidationConfig().WithDateTime(now)
	res, err := path.Validate(cfg, nil)
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if !res.Certificate().Equals(leafCert) {
		t.Fatalf("result leaf mismatch")
	}

	// Peer-supplied CertificateChain must fail without explicit trust anchor
	chain := NewCertificateChain(leafCert, interCert, rootCert)
	peerPath, err := chain.CertificationPath()
	if err != nil {
		t.Fatalf("CertificationPath: %v", err)
	}
	if _, err := peerPath.Validate(cfg, nil); !errors.Is(err, ErrPathValidation) {
		t.Fatalf("expected ErrPathValidation without trust anchor, got %v", err)
	}
	// With explicit trust anchor it succeeds
	if _, err := peerPath.Validate(cfg.WithTrustAnchor(rootCert), nil); err != nil {
		t.Fatalf("peerPath with explicit anchor failed: %v", err)
	}

	// Expired check
	if _, err := path.Validate(cfg.WithDateTime(now.Add(48*time.Hour)), nil); !errors.Is(err, ErrPathValidation) {
		t.Fatalf("expected ErrPathValidation for expired cert, got %v", err)
	}
}

func TestNameConstraintsAndWildcardExclusion(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	val := NewValidity(now.Add(-time.Hour), now.Add(24*time.Hour))

	caPriv, caPub := genECKey(t)
	_, leafPub := genECKey(t)

	caDN := mustDN(t, "CN=Constrained CA,O=Example Test,C=BE")
	leafDN := mustDN(t, "CN=web.example.test,O=Example Test,C=BE")

	permDNS, _ := NewDNSName("example.test")
	exclDNS, _ := NewDNSName("admin.example.test")
	permIP, _ := NewIPAddress(netip.MustParseAddr("192.0.2.0"), []byte{255, 255, 255, 0})

	caCert, err := NewTBSCertificate(caDN, caPub, caDN, val).
		WithSerialNumber(big.NewInt(10)).
		WithExtensions(
			NewBasicConstraints(true, true, nil),
			NewKeyUsage(true, KeyUsageKeyCertSign),
			NewNameConstraints(true,
				[]GeneralSubtree{{Base: permDNS}, {Base: permIP}},
				[]GeneralSubtree{{Base: exclDNS}},
			),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), caPriv, nil)
	if err != nil {
		t.Fatalf("sign ca: %v", err)
	}

	// Allowed leaf
	okDNS, _ := NewDNSName("api.example.test")
	okIP, _ := NewIPAddress(netip.MustParseAddr("192.0.2.42"), nil)
	okLeaf, err := NewTBSCertificate(leafDN, leafPub, caDN, val).
		WithSerialNumber(big.NewInt(11)).
		WithExtensions(
			NewSubjectAlternativeName(false, NewGeneralNames(okDNS, okIP)),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), caPriv, nil)
	if err != nil {
		t.Fatalf("sign okLeaf: %v", err)
	}
	path, _ := BuildCertificationPathToTarget(okLeaf, NewCertificateBundle(caCert), nil)
	if _, err := path.Validate(HardenedPathValidationConfig().WithDateTime(now), nil); err != nil {
		t.Fatalf("expected allowed leaf to pass: %v", err)
	}

	// Wildcard *.example.test must be caught by excluded admin.example.test!
	wildDNS, _ := NewDNSName("*.example.test")
	wildLeaf, _ := NewTBSCertificate(leafDN, leafPub, caDN, val).
		WithSerialNumber(big.NewInt(12)).
		WithExtensions(NewSubjectAlternativeName(false, NewGeneralNames(wildDNS))).
		Sign(cryptotypes.ECDSAWithSHA256(), caPriv, nil)
	wildPath, _ := BuildCertificationPathToTarget(wildLeaf, NewCertificateBundle(caCert), nil)
	if _, err := wildPath.Validate(HardenedPathValidationConfig().WithDateTime(now), nil); !errors.Is(err, ErrPathValidation) {
		t.Fatalf("expected wildcard leaf to be rejected by excluded subtree, got %v", err)
	}
}

func TestCSRAndForbiddenExtensionGuard(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	priv, _ := cryptotypes.PrivateKeyInfoFromStdlib(rsaKey)
	pub, _ := priv.PublicKeyInfo()

	sanDNS, _ := NewDNSName("csr.example.test")
	info, err := NewCertificationRequestInfo(mustDN(t, "CN=csr.example.test"), pub).
		WithExtensionRequest(NewExtensions(
			NewSubjectAlternativeName(false, NewGeneralNames(sanDNS)),
			NewBasicConstraints(true, true, nil), // attacker tries to request CA=true!
		))
	if err != nil {
		t.Fatalf("WithExtensionRequest: %v", err)
	}
	csr, err := info.Sign(cryptotypes.SHA256WithRSA(), priv, nil)
	if err != nil {
		t.Fatalf("CSR Sign: %v", err)
	}
	ok, err := csr.Verify(nil)
	if err != nil || !ok {
		t.Fatalf("CSR Verify = %v, %v", ok, err)
	}

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	val := NewValidity(now, now.Add(time.Hour))
	issuerDN := mustDN(t, "CN=Example CA")

	for _, allowed := range [][]string{nil, {}} {
		tbs, err := TBSCertificateFromCSR(csr, issuerDN, val, allowed)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := tbs.Extensions().SubjectAlternativeName(); ok {
			t.Fatal("copied SAN without an explicit allowlist")
		}
		if _, ok := tbs.Extensions().SubjectKeyIdentifier(); !ok {
			t.Fatal("missing derived subject key identifier")
		}
	}

	// Passing a forbidden extension in allowlist must error
	if _, err := TBSCertificateFromCSR(csr, issuerDN, val, []string{OIDExtBasicConstraints}); !errors.Is(err, ErrForbiddenExtension) {
		t.Fatalf("expected ErrForbiddenExtension, got %v", err)
	}

	// Allowing only SAN copies SAN and drops BasicConstraints
	tbs, err := TBSCertificateFromCSR(csr, issuerDN, val, []string{OIDExtSubjectAltName})
	if err != nil {
		t.Fatalf("TBSCertificateFromCSR: %v", err)
	}
	if _, hasBC := tbs.Extensions().BasicConstraints(); hasBC {
		t.Fatalf("BasicConstraints must never be copied from CSR")
	}
	if _, hasSAN := tbs.Extensions().SubjectAlternativeName(); !hasSAN {
		t.Fatalf("expected SAN to be copied from CSR")
	}
	if _, hasSKI := tbs.Extensions().SubjectKeyIdentifier(); !hasSKI {
		t.Fatalf("expected SKI to be added automatically")
	}
}

func TestAttributeCertificateSignAndValidate(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	val := NewValidity(now.Add(-time.Hour), now.Add(24*time.Hour))

	rootPriv, rootPub := genECKey(t)
	aaPriv, aaPub := genECKey(t)
	_, holderPub := genECKey(t)

	rootDN := mustDN(t, "CN=AC Root CA,O=Example Test")
	aaDN := mustDN(t, "CN=Example Attribute Authority,O=Example Test")
	holderDN := mustDN(t, "CN=Holder User,O=Example Test")

	rootCert, _ := NewTBSCertificate(rootDN, rootPub, rootDN, val).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(NewBasicConstraints(true, true, nil), NewKeyUsage(true, KeyUsageKeyCertSign)).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)

	aaCert, _ := NewTBSCertificate(aaDN, aaPub, rootDN, val).
		WithSerialNumber(big.NewInt(2)).
		WithExtensions(NewBasicConstraints(true, false, nil), NewKeyUsage(true, KeyUsageDigitalSignature)).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)

	holderCert, _ := NewTBSCertificate(holderDN, holderPub, rootDN, val).
		WithSerialNumber(big.NewInt(3)).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)

	is, err := IssuerSerialFromCertificate(holderCert)
	if err != nil {
		t.Fatalf("IssuerSerialFromCertificate: %v", err)
	}
	v2, err := V2FormFromDN(aaDN)
	if err != nil {
		t.Fatalf("V2FormFromDN: %v", err)
	}
	roleAT, _ := x501.AttributeTypeFromOID(OIDACRole)
	roleVal, _ := x501.NewAttributeValue(OIDACRole, asn1.NewSequence(asn1.NewImplicitlyTagged(1, asn1.NewSequence())))
	ac, err := NewAttributeCertificateInfo(
		&Holder{BaseCertificateID: is},
		v2,
		AttCertValidityPeriod{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)},
		x501.NewAttribute(roleAT, roleVal),
	).WithExtensions(NewNoRevocationAvailable(false)).Sign(cryptotypes.ECDSAWithSHA256(), aaPriv, nil)
	if err != nil {
		t.Fatalf("AC Sign: %v", err)
	}

	der, err := ac.ToDER()
	if err != nil {
		t.Fatalf("AC ToDER: %v", err)
	}
	decAC, err := AttributeCertificateFromDER(der)
	if err != nil {
		t.Fatalf("AttributeCertificateFromDER: %v", err)
	}

	trust := NewCertificateBundle(rootCert)
	holderPath, _ := BuildCertificationPathToTarget(holderCert, trust, nil)
	issuerPath, _ := BuildCertificationPathToTarget(aaCert, trust, nil)

	cfg := ACValidationConfig{
		HolderPath:                  holderPath,
		IssuerPath:                  issuerPath,
		PathConfig:                  HardenedPathValidationConfig().WithDateTime(now),
		EvaluationTime:              now,
		TrustedAttributeAuthorities: NewCertificateBundle(aaCert),
	}
	if err := ValidateAttributeCertificate(decAC, cfg, nil); err != nil {
		t.Fatalf("ValidateAttributeCertificate failed: %v", err)
	}

	// Untrusted AA must fail
	cfg.TrustedAttributeAuthorities = NewCertificateBundle(holderCert)
	if err := ValidateAttributeCertificate(decAC, cfg, nil); !errors.Is(err, ErrACValidation) {
		t.Fatalf("expected ErrACValidation for untrusted AA, got %v", err)
	}
}
