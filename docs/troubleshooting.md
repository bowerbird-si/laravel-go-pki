# Troubleshooting

Diagnose and fix common decoding, PEM, CSR, StringPrep, attribute certificate, and RFC 5280 path validation errors.

## `asn1.ErrDepthLimit`, `asn1.ErrElementLimit`, or `asn1.ErrLengthLimit`

**Symptom:** Decoding a DER buffer fails with `asn1: maximum nesting depth exceeded`, `asn1: maximum element count exceeded`, or `asn1: maximum length exceeded`.

**Cause:** The input exceeded `asn1.DefaultLimits()` (`MaxNestingDepth: 64`, `MaxElements: 65536`, `MaxLength: 16 MiB`) or custom limits configured in `laravelpki.Config.ASN1Limits`.

**Fix:** Reject untrusted inputs that hit these bounds. For trusted large structures (such as internal bundles), pass explicit limits via `asn1.FromDERExactWithLimits` or raise `PKI_MAX_ASN1_LENGTH` / `PKI_MAX_ASN1_ELEMENTS`.

## `pem.ErrInvalidPEM` or `pem.ErrDecodeBase64`

**Symptom:** `pem.FromString` or `Service.ParseCertificatePEM` rejects a PEM string that looks valid.

**Cause:** The header and footer labels do not match (`BEGIN CERTIFICATE` vs. `END X509 CERTIFICATE`), the base64 body has missing padding or non-base64 bytes, or the file uses unexpected headers.

**Fix:** Ensure matching `-----BEGIN <LABEL>-----` and `-----END <LABEL>-----` markers and standard padded base64. For files containing multiple PEM blocks, use `pem.BundleFromString` or `Service.ValidatePEMChain`.

## `x509.ErrPathValidation`: `no valid policies`

**Symptom:** Path validation fails with `x509: certification path validation failed: no valid policies` when `WithExplicitPolicy(true)` is enabled.

**Cause:** `PathValidator` evaluates every certificate in the path slice from index 0, matching upstream `spomky-labs/pki-framework`. If the trust anchor certificate is included in the path and has no `CertificatePolicies` extension, the valid policy tree becomes null at depth 1.

**Fix:** Either include `CertificatePolicies` (for example `x509.OIDAnyPolicy`) on the trust anchor certificate, or construct the path from intermediates + leaf and pass the root via `cfg.WithTrustAnchor(rootCert)`.

## `x509.ErrPathValidation`: `a peer-supplied certificate chain requires an explicit trust anchor`

**Symptom:** Calling `Validate` on a path created by `x509.CertificationPathFromCertificateChain` fails immediately.

**Cause:** Peer-supplied chains must never self-trust their own first certificate.

**Fix:** Pass a locally trusted anchor via `cfg.WithTrustAnchor(trustedRoot)` or build the path with `x509.BuildCertificationPathToTarget(target, trustAnchors, intermediates)`.

## `x509.ErrPathValidation`: weak signature algorithm or key too small

**Symptom:** A chain that validates under `DefaultPathValidationConfig()` fails under `HardenedPathValidationConfig()` or `laravelpki`.

**Cause:** `HardenedPathValidationConfig()` rejects SHA-1 signatures, RSA keys smaller than 2048 bits, and EC keys smaller than 224 bits.

**Fix:** Re-issue certificates with SHA-256 or stronger and RSA >= 2048 bits, ECDSA P-256+, or Ed25519/Ed448. Only disable `PKI_HARDENED_POLICY` when verifying legacy archived artifacts.

## `x509.ErrForbiddenExtension`

**Symptom:** `x509.TBSCertificateFromCSR` returns `x509: forbidden CSR extension`.

**Cause:** The `allowedExtensionOIDs` slice included a CA-privilege or policy OID from `x509.ForbiddenCSRExtensions` (such as `BasicConstraints`, `KeyUsage`, or `NameConstraints`).

**Fix:** Remove privileged OIDs from `allowedExtensionOIDs` and set CA, `KeyUsage`, and constraint extensions explicitly from your issuer policy via `WithAdditionalExtensions`.

## `x501.ErrStringPrep` during DN comparison or path validation

**Symptom:** `Name.Equals` returns `x501.ErrStringPrep`, or path validation fails with `name preparation failed`.

**Cause:** A distinguished name attribute contains a prohibited RFC 4518 code point (such as a control character or unassigned private-use character) or more than 30 consecutive combining marks (`x501.MaxCombiningMarks`).

**Fix:** Reject the certificate or sanitize input strings before building DNs. Path validation intentionally fails closed so malformed names cannot evade `NameConstraints`.

## `x509.ErrACValidation`: Attribute Authority must not be a CA

**Symptom:** `x509.ValidateAttributeCertificate` rejects a validly signed attribute certificate.

**Cause:** RFC 5755 §5 forbids an Attribute Authority certificate from having `BasicConstraints(CA=true)` or missing `digitalSignature`/`nonRepudiation` key usage.

**Fix:** Issue a dedicated end-entity AA certificate with `BasicConstraints(CA=false)` and `KeyUsageDigitalSignature`, and include it in `ACValidationConfig.TrustedAttributeAuthorities`.

## `cryptotypes.ErrAlgorithmKeyMismatch`

**Symptom:** `Sign` or `Verify` returns `cryptotypes: signature algorithm does not support key algorithm`.

**Cause:** The `AlgorithmIdentifier` does not match the key type (for example signing with `ECDSAWithSHA256()` using an RSA or Ed25519 key).

**Fix:** Pair RSA keys with `SHA256WithRSA()` (or PSS), ECDSA keys with `ECDSAWithSHA256()`/`384`/`512`, Ed25519 with `Ed25519Alg()`, and Ed448 with `Ed448Alg()`.
