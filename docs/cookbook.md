# Cookbook

End-to-end recipes for issuing certificate hierarchies, validating peer chains in Laravel for Go, handling untrusted CSRs, and verifying attribute certificates.

Every recipe on this page is backed by compiled tests in [`cookbook_test.go`](../cookbook_test.go) and [`laravelpki/cookbook_test.go`](../laravelpki/cookbook_test.go).

## Issue and validate a two-tier CA hierarchy

**Goal:** Create a root CA, an issuing intermediate CA with `pathLenConstraint=0`, and an Ed25519 server leaf certificate, then validate the leaf under `HardenedPathValidationConfig`.

**Setup:** Import `github.com/bowerbird-si/laravel-go-pki`, `cryptotypes`, `x501`, and `x509`.

```go
now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
rootValidity := x509.NewValidity(now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
interValidity := x509.NewValidity(now.Add(-time.Hour), now.Add(180*24*time.Hour))
leafValidity := x509.NewValidity(now.Add(-time.Hour), now.Add(30*24*time.Hour))

rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
rootPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(rootKey)
rootPub, _ := rootPriv.PublicKeyInfo()

interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
interPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(interKey)
interPub, _ := interPriv.PublicKeyInfo()

_, leafKey, _ := ed25519.GenerateKey(rand.Reader)
leafPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(leafKey)
leafPub, _ := leafPriv.PublicKeyInfo()

rootDN, _ := x501.NameFromString("CN=Example Root CA,O=Example Org,C=BE")
interDN, _ := x501.NameFromString("CN=Example Issuing CA,O=Example Org,C=BE")
leafDN, _ := x501.NameFromString("CN=api.example.test,O=Example Org,C=BE")

zero := 0
rootCert, _ := x509.NewTBSCertificate(rootDN, rootPub, rootDN, rootValidity).
	WithSerialNumber(big.NewInt(1)).
	WithExtensions(
		x509.NewBasicConstraints(true, true, nil),
		x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign|x509.KeyUsageCRLSign),
		x509.NewSubjectKeyIdentifier(false, rootPub.KeyIdentifier()),
	).
	Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)

interCert, _ := x509.NewTBSCertificate(interDN, interPub, rootDN, interValidity).
	WithSerialNumber(big.NewInt(2)).
	WithIssuerCertificate(rootCert).
	WithExtensions(
		x509.NewBasicConstraints(true, true, &zero),
		x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
		x509.NewSubjectKeyIdentifier(false, interPub.KeyIdentifier()),
	).
	Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)

eku, _ := x509.NewExtendedKeyUsage(false, x509.OIDEKUServerAuth)
sanName, _ := x509.NewDNSName("api.example.test")
leafCert, _ := x509.NewTBSCertificate(leafDN, leafPub, interDN, leafValidity).
	WithSerialNumber(big.NewInt(3)).
	WithIssuerCertificate(interCert).
	WithExtensions(
		x509.NewBasicConstraints(true, false, nil),
		x509.NewKeyUsage(true, x509.KeyUsageDigitalSignature),
		eku,
		x509.NewSubjectAlternativeName(false, x509.NewGeneralNames(sanName)),
	).
	Sign(cryptotypes.ECDSAWithSHA256(), interPriv, nil)

res, err := pki.ValidateTarget(
	leafCert,
	x509.NewCertificateBundle(rootCert),
	x509.NewCertificateBundle(interCert),
	x509.HardenedPathValidationConfig().WithDateTime(now),
)
```

**How it works and pitfalls:** `WithIssuerCertificate` copies the issuer's DN and adds an `AuthorityKeyIdentifier` pointing to the issuer's `SubjectKeyIdentifier`. Setting `pathLenConstraint = 0` on `interCert` prevents it from issuing further sub-CAs.

## Validate a client PEM chain in a Laravel for Go route

**Goal:** Accept a client-submitted PEM certificate chain over HTTP, validate it against application-configured trust anchors, and return distinct HTTP status codes for parse vs. trust errors.

**Setup:** Register `laravelpki.New` in `laravel.Options.Packages` with `TrustAnchorsPEM` or `TrustAnchorsFile`.

```go
type verifyRequest struct {
	ChainPEM string `json:"chain_pem"`
}

r.Post("/certs/verify", func(req *web.Request) *web.Response {
	var body verifyRequest
	if err := json.NewDecoder(req.Request.Body).Decode(&body); err != nil {
		resp := web.JSON(map[string]string{"error": "invalid request"})
		resp.Status = http.StatusBadRequest
		return resp
	}
	res, err := laravelpki.From(req.Context()).ValidatePEMChain(body.ChainPEM)
	if err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, x509.ErrPathValidation) {
			status = http.StatusForbidden
		}
		resp := web.JSON(map[string]string{"error": err.Error()})
		resp.Status = status
		return resp
	}
	return web.JSON(map[string]string{
		"subject": res.Certificate().TBSCertificate().Subject().String(),
	})
})
```

**How it works and pitfalls:** `ValidatePEMChain` enforces both `PEMLimits` and `ASN1Limits`, treats the first PEM certificate as the target leaf and any remaining certificates as untrusted intermediates, and anchors validation only in the application's configured trust store—never in a root sent by the client.

## Issue a certificate safely from an untrusted CSR

**Goal:** Verify a CSR's proof-of-possession signature and copy only an explicit allowlist of safe extensions while blocking CA privilege escalation.

**Setup:** You have an issuing CA certificate (`caCert`) and private key (`caPriv`), plus a client-submitted `csr`.

```go
ok, err := csr.Verify(nil)
if err != nil || !ok {
	return errors.New("CSR proof-of-possession signature failed")
}

// Explicitly allow only SubjectAlternativeName.
// Even if the CSR requested BasicConstraints(CA=true), it is dropped.
tbs, err := x509.TBSCertificateFromCSR(
	csr,
	caCert.TBSCertificate().Subject(),
	validity,
	[]string{x509.OIDExtSubjectAltName},
)
if err != nil {
	return err
}

issued, err := tbs.
	WithSerialNumber(big.NewInt(42)).
	WithIssuerCertificate(caCert).
	WithAdditionalExtensions(
		x509.NewBasicConstraints(true, false, nil),
		x509.NewKeyUsage(true, x509.KeyUsageDigitalSignature),
	).
	Sign(cryptotypes.ECDSAWithSHA256(), caPriv, nil)
```

**How it works and pitfalls:** Always verify every copied SAN and subject field against your authorization policy before signing. Passing any OID in `x509.ForbiddenCSRExtensions` (such as `x509.OIDExtBasicConstraints` or `x509.OIDExtNameConstraints`) inside `allowedExtensionOIDs` fails immediately with `x509.ErrForbiddenExtension`.

## Enforce NameConstraints and explicit policy OIDs

**Goal:** Restrict an intermediate CA to `example.test` excluding `forbidden.example.test`, and require a specific certificate policy OID along the path.

**Setup:** Build `rootCert` with `CertificatePolicies(anyPolicy)` and `interCert` with `NameConstraints` and `CertificatePolicies(policyOID)`.

```go
permDNS, _ := x509.NewDNSName("example.test")
exclDNS, _ := x509.NewDNSName("forbidden.example.test")
polExt, _ := x509.NewCertificatePolicies(false, x509.PolicyInformation{OID: policyOID})

interCert, _ := x509.NewTBSCertificate(interDN, interPub, rootDN, validity).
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

cfg := x509.HardenedPathValidationConfig().
	WithDateTime(now).
	WithExplicitPolicy(true).
	WithPolicySet(policyOID)

_, err := pki.ValidateTarget(
	leafCert,
	x509.NewCertificateBundle(rootCert),
	x509.NewCertificateBundle(interCert),
	cfg,
)
```

**How it works and pitfalls:** A leaf carrying `forbidden.example.test` in its SAN fails with `x509.ErrPathValidation`. Remember that when `WithExplicitPolicy(true)` is enabled, every certificate processed in the path slice must carry a matching policy or `anyPolicy`.

## Issue and validate an RFC 5755 attribute certificate

**Goal:** Bind a role attribute to a holder's public key certificate and validate both certification paths plus the AC signature and validity window.

**Setup:** Create a root CA, an Attribute Authority certificate (`aaCert`, non-CA with `KeyUsageDigitalSignature`), and a holder certificate (`holderCert`).

```go
holderID, _ := x509.IssuerSerialFromCertificate(holderCert)
issuerForm, _ := x509.V2FormFromDN(aaCert.TBSCertificate().Subject())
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

ac, _ := acInfo.Sign(cryptotypes.ECDSAWithSHA256(), aaPriv, nil)

anchors := x509.NewCertificateBundle(rootCert)
holderPath, _ := x509.BuildCertificationPathToTarget(holderCert, anchors, nil)
issuerPath, _ := x509.BuildCertificationPathToTarget(aaCert, anchors, nil)

err := x509.ValidateAttributeCertificate(ac, x509.ACValidationConfig{
	HolderPath:                  holderPath,
	IssuerPath:                  issuerPath,
	PathConfig:                  x509.HardenedPathValidationConfig().WithDateTime(now),
	EvaluationTime:              now,
	TrustedAttributeAuthorities: x509.NewCertificateBundle(aaCert),
}, nil)
```

**How it works and pitfalls:** RFC 5755 §5 requires that an Attribute Authority certificate must not be a CA (`BasicConstraints.IsCA() == false`). Passing a CA certificate as the AA fails with `x509.ErrACValidation`.

## Decode untrusted ASN.1 DER with tight bounds

**Goal:** Reject deeply nested or oversized untrusted DER payloads before they allocate work or stack frames.

```go
tight := asn1.Limits{
	MaxNestingDepth: 3,
	MaxElements:     128,
	MaxLength:       4096,
}
el, err := asn1.FromDERExactWithLimits(untrustedDER, tight)
if errors.Is(err, asn1.ErrDepthLimit) {
	return errors.New("ASN.1 payload nested too deeply")
}
```

**How it works and pitfalls:** Zero fields in `asn1.Limits` fall back to `asn1.DefaultLimits()`. Always pass positive values for each bound you want to tighten.
