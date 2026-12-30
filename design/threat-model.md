# Threat model: laravel-go-pki

## Scope and assets

`laravel-go-pki` parses untrusted ASN.1 DER, RFC 7468 PEM, X.501 Distinguished Names, cryptographic key envelopes, X.509 public key certificates, PKCS#10 certification requests (CSRs), and RFC 5755 attribute certificates, and performs RFC 5280 certification-path validation and RFC 5755 attribute-certificate validation.

Assets protected:
- Trust decisions made by applications validating peer certificate chains or attribute certificates.
- CA issuance decisions when building a `TBSCertificate` from an untrusted CSR.
- Process availability (CPU and memory) when parsing hostile ASN.1, PEM, DN, name-constraint, or policy-graph inputs.
- Confidentiality of private key material supplied by the application.

## Trust boundaries

1. **Untrusted wire inputs**: DER bytes, PEM strings, DN strings, peer-supplied certificate chains, CSRs, and attribute certificates. All are treated as attacker-controlled before any signature is verified.
2. **Trusted configuration**: Root/trust-anchor certificates (`CertificateBundle`), trusted attribute authorities (`TrustedAttributeAuthorities`), evaluation clock (`DateTime`), allowed signature algorithms, key-size floors, and explicit CSR extension allowlists.
3. **Cryptographic primitives**: Delegated strictly to Go's standard library (`crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/aes`, `crypto/des`, `crypto/cipher`, `crypto/sha*`, `crypto/md5`, `crypto/rand`) and `github.com/cloudflare/circl/sign/ed448` for Ed448. No cryptographic primitives are hand-rolled.

## Threats and mitigations

### T1. Denial of service via hostile ASN.1, PEM, or Unicode inputs
- **Risk**: Deeply nested DER sequences exhausting the stack; huge length fields or element counts exhausting memory; long base-128 tags/OIDs causing quadratic arithmetic; backtracking ReDoS in PEM parsing; combining-mark runs causing quadratic Unicode NFKC normalization; exponential policy-tree growth; quadratic name-constraint cross-products.
- **Mitigations**:
  - `asn1.Limits` enforces `MaxNestingDepth` (default 64), `MaxElements` (default 65,536), and `MaxLength` (default 16 MiB).
  - `asn1.MaxBase128Octets = 9` caps long-form tags and OID sub-identifiers.
  - `pem` uses a single-pass linear scanner (no backtracking regex) bounded by `MaxInputBytes` (16 MiB) and `MaxBlocks` (4,096).
  - `x501.PrepareString` enforces UAX #15 stream-safe combining mark limit (`MaxCombiningMarks = 30`) before NFKC normalization.
  - `x509.BuildAllPathsToTarget` enforces `MaxBuilderPathLength = 10`, `MaxBuilderPaths = 100`, `MaxBuilderVisitedNodes = 1000`, and SHA-256 cycle detection.
  - `PolicyTree` enforces `MaxPolicyNodes = 5000` and `MaxPolicySteps = 262144`.
  - `PathValidator` enforces `MaxNameConstraintComparisons = 65536`.

### T2. DER malleability and signed-structure confusion
- **Risk**: Re-encoding a decoded `TBSCertificate` or accepting non-canonical DER (non-minimal lengths/integers, constructed primitives, non-0xFF booleans, trailing bytes, non-zero bitstring padding, mismatched outer/inner `signatureAlgorithm`) can allow signature confusion or parser differentials.
- **Mitigations**:
  - Strict X.690 DER decoding rejects BER indefinite-length encodings (`0x80`), non-minimal lengths, non-minimal integers, non-0xFF boolean true, constructed primitive-only types, non-zero bitstring padding, leading `0x80` in OIDs/tags, and trailing bytes.
  - `signedDEREnvelope` preserves the exact wire outer DER and TBS DER bytes for `Verify()` and `ToDER()` and requires `signatureValue` unused bits == 0.
  - `CertificateFromDER` and `AttributeCertificateFromDER` verify exact byte-for-byte equality between the outer `signatureAlgorithm` and inner TBS `signature` algorithm identifier.
  - `ECSignature` enforces canonical DER round-trip and `MaxECSignatureDERLength = 173`.

### T3. Self-signed / untrusted anchor bypass in path validation
- **Risk**: Validating a peer-supplied chain without a pinned trust anchor merely checks internal consistency against an attacker-chosen root.
- **Mitigations**:
  - `CertificationPathFromCertificateChain` marks the path as peer-supplied and refuses `Validate()` unless `PathValidationConfig.WithTrustAnchor(...)` is explicitly configured.
  - `BuildCertificationPathToTarget` only anchors paths in the caller's explicit `trustAnchors` bundle.
  - `Certificate.Equals` compares full DER encodings in constant time (`subtle.ConstantTimeCompare`), preventing subject/serial collisions from matching a trusted bundle entry.

### T4. Weak cryptography and legacy X.509 downgrade
- **Risk**: MD2/MD4/MD5/SHA-1 collisions, small RSA moduli, RSA exponent 1 (trivial forgery), weak EC curves, or v1/v2 end-entity certificates masquerading as intermediate CAs.
- **Mitigations**:
  - `DefaultAllowedSignatureAlgorithms` excludes MD2, MD4 and MD5 and permits RSASSA-PSS and ML-DSA; `HardenedPathValidationConfig()` additionally excludes SHA-1 and raises floors to RSA >= 2048 bits and EC >= 224 bits.
  - RSA public exponents `< 3` or even are unconditionally rejected regardless of key-size floor.
  - Version 1 and 2 intermediates are rejected by default (`LegacyV1IntermediatesTrusted = false`).
  - Unrecognized critical extensions fail validation closed unless explicitly declared via `WithAdditionalCriticalExtensions`.

### T5. CSR extension injection (privilege escalation)
- **Risk**: A CSR submitter requests `basicConstraints (cA=true)`, `keyUsage (keyCertSign)`, `nameConstraints`, or a critical unknown extension.
- **Mitigations**:
  - `TBSCertificateFromCSR` defaults to copying zero requested extensions unless explicitly allowlisted, unconditionally rejects any OID in `ForbiddenCSRExtensions` (12 issuer-controlled extensions), and never copies critical unknown extensions.

### T6. Name-constraint evasion
- **Risk**: Wildcard `*.example.test` bypassing an excluded `admin.example.test`, URL parser differentials (backslashes, multi-`@`, IP literals), or invisible/prohibited Unicode characters evading DirectoryName constraints.
- **Mitigations**:
  - Excluded DNS subtrees use wildcard intersection (`intersectsDNSConstraint`).
  - URI host extraction follows RFC 3986 strictly and rejects backslashes, multiple `@`, bracketed literals, and numeric IPv4 hosts.
  - RFC 4518 `PrepareString` strips invisible/ignorable characters, folds case across NFKC, rejects prohibited/unassigned/surrogate code points, and fails path validation closed on any preparation error.

## Non-goals and caller responsibilities

- **Revocation (CRL / OCSP)**: Following upstream `spomky-labs/pki-framework` 1.7.0, `PathValidator` does **not** fetch CRLs or query OCSP responders. Applications requiring revocation checks must perform them separately.
- **CSR proof-of-possession**: `TBSCertificateFromCSR` does not verify the CSR signature automatically; issuers must call `csr.Verify(nil)` first.
- **Hostname / TLS profile matching**: `PathValidator` validates the X.509 certification path per RFC 5280 §6.1; TLS server identity matching (RFC 6125) and EKU policy checks are the application's responsibility.
- **Attribute Authority authorization**: Callers validating RFC 5755 attribute certificates should populate `ACValidationConfig.TrustedAttributeAuthorities` so only designated authorities are accepted.
