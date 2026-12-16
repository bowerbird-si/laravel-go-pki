# Certificates and path validation

Build, parse, sign, and validate X.501 distinguished names, X.509 certificates, extensions, PKCS#10 CSRs, RFC 5755 attribute certificates, and certification paths.

## X.501 distinguished names and StringPrep

Package `x501` parses RFC 2253 / RFC 4514 distinguished names and compares them using RFC 4518 StringPrep (NFKC normalization, case folding, whitespace collapse, and prohibited code point rejection).

```go
a, err := x501.NameFromString("CN=Alice  Example, O=Example Org, C=BE")
if err != nil {
	return err
}
b, err := x501.NameFromString("cn=alice example,o=example org,c=be")
if err != nil {
	return err
}
equal, err := a.Equals(b)
```

`Name.Equals` returns `(false, x501.ErrStringPrep)` when either name contains prohibited characters or more than `x501.MaxCombiningMarks` (`30`) consecutive combining marks. Path validation treats `ErrStringPrep` as a hard failure (`x509.ErrPathValidation`) so malformed names cannot bypass `NameConstraints`.

## X.509 certificates and extensions

Package `x509` preserves exact wire DER bytes (`SignedDER`) for decoded certificates, CSRs, and attribute certificates so `Verify()` and `ToDER()` operate on the original signed bytes without re-encoding malleability.

All 20 RFC 5280 / RFC 5755 extensions from `spomky-labs/pki-framework` 1.6.4 are supported:

- `AuthorityKeyIdentifier`, `SubjectKeyIdentifier`, `KeyUsage`, `ExtendedKeyUsage`, `BasicConstraints`
- `CertificatePolicies`, `PolicyMappings`, `PolicyConstraints`, `InhibitAnyPolicy`
- `SubjectAlternativeName`, `IssuerAlternativeName`, `NameConstraints`
- `CRLDistributionPoints`, `FreshestCRL`, `AuthorityInformationAccess`, `SubjectInformationAccess`, `InhibitAnyPolicy`
- `SubjectDirectoryAttributes`, `PrivateKeyUsagePeriod`, `TargetInformation`, `NoRevocationAvailable`, `AAControls`
- Plus `UnknownExtension` for unrecognized extension OIDs (rejected when marked critical unless explicitly allowed by configuration).

## PKCS#10 certification requests (CSRs)

Build a CSR with `x509.NewCertificationRequestInfo`, attach optional requested extensions with `WithExtensionRequest`, sign with `Sign`, and verify proof-of-possession with `Verify`.

When turning an untrusted CSR into a `TBSCertificate`, call `x509.TBSCertificateFromCSR(csr, issuerDN, validity, allowedExtensionOIDs)`:

- `allowedExtensionOIDs` defaults to empty (`nil`): no requested extensions are copied unless you explicitly name their OIDs.
- Nine CA-privilege and policy extension OIDs (`x509.ForbiddenCSRExtensions`, including `BasicConstraints`, `KeyUsage`, `NameConstraints`, `PolicyConstraints`, `PolicyMappings`, `InhibitAnyPolicy`, `AuthorityKeyIdentifier`, `CertificatePolicies`, and `AuthorityInformationAccess`) are rejected with `x509.ErrForbiddenExtension` even if passed in `allowedExtensionOIDs`.
- Unknown critical extensions requested in a CSR are never copied.

## RFC 5755 attribute certificates

Construct v2 attribute certificates with `x509.NewAttributeCertificateInfo`, sign with `Sign`, and validate with `x509.ValidateAttributeCertificate(ac, cfg, engine)`. Validation checks:

1. Holder certification path validity and holder identity match (`baseCertificateID` or `entityName`).
2. Attribute Authority (AA) issuer certification path validity, trusted AA membership, `BasicConstraints` non-CA rule for AAs, and `KeyUsage` (`digitalSignature` or `nonRepudiation`).
3. Cryptographic signature of the AC under the AA's public key.
4. Evaluation time against `AttCertValidityPeriod`.
5. `TargetInformation` match against configured targets, and rejection of unrecognized critical extensions.

## RFC 5280 certification-path validation

Build paths from trust anchors through untrusted intermediates with `x509.BuildCertificationPathToTarget` (bounded at `MaxBuilderPathLength = 10`, `MaxBuilderVisitedNodes = 1000`, and `MaxBuilderPaths = 100`), or call the root helper `pki.ValidateTarget`.

Choose between two validation presets:

| Setting | `DefaultPathValidationConfig()` | `HardenedPathValidationConfig()` |
| --- | --- | --- |
| `MaxLength` | `3` | `3` |
| Weak signature hashes (MD2/MD4/MD5) | Rejected | Rejected |
| SHA-1 signatures | Allowed (PHP parity) | Rejected |
| Minimum RSA key size | `1024` bits | `2048` bits |
| Minimum EC key size | `160` bits | `224` bits |
| Legacy v1/v2 intermediate CAs | Rejected (`false`) | Rejected (`false`) |

Use `HardenedPathValidationConfig()` for production verification unless you specifically need upstream compatibility with legacy SHA-1 or smaller RSA test fixtures.

> Note on explicit policies: `PathValidator` processes every certificate in the path slice starting at index 0, matching upstream `spomky-labs/pki-framework`. When `WithExplicitPolicy(true)` is set, either include a `CertificatePolicies` extension (such as `x509.OIDAnyPolicy`) on the trust anchor certificate or pass the trust anchor via `WithTrustAnchor(rootCert)` separately from the intermediate and leaf certificates.

## Laravel for Go configuration

`laravelpki.New` loads these environment variables before running your configure callbacks:

| Environment variable | Config field | Default |
| --- | --- | --- |
| `PKI_TRUST_ANCHORS_PEM` | `TrustAnchorsPEM` | `""` |
| `PKI_TRUST_ANCHORS_FILE` | `TrustAnchorsFile` | `""` |
| `PKI_HARDENED_POLICY` | `HardenedPolicy` | `true` |
| `PKI_MAX_PATH_LENGTH` | `MaxPathLength` | `3` |
| `PKI_ALLOW_LEGACY_V1_CA` | `AllowLegacyV1Intermediates` | `false` |
| `PKI_ADDITIONAL_CRITICAL_EXTENSIONS` | `AdditionalCriticalExtensions` | `[]` |
| `PKI_MAX_ASN1_DEPTH` | `ASN1Limits.MaxNestingDepth` | `64` |
| `PKI_MAX_ASN1_ELEMENTS` | `ASN1Limits.MaxElements` | `65536` |
| `PKI_MAX_ASN1_LENGTH` | `ASN1Limits.MaxLength` | `16777216` |
| `PKI_MAX_PEM_BYTES` | `PEMLimits.MaxInputBytes` | `16777216` |
| `PKI_MAX_PEM_BLOCKS` | `PEMLimits.MaxBlocks` | `4096` |
