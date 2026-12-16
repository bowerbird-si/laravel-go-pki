# Security

Trust boundaries, enforced parser and validator bounds, cryptographic primitives, and responsibilities the application still owns.

For the full threat analysis see the [threat model](../design/threat-model.md). To report a vulnerability privately, follow [SECURITY.md](../SECURITY.md).

## Trust boundaries

Treat all DER blobs, PEM bundles, certificates, CSRs, attribute certificates, distinguished names, and peer-supplied chains from network or user input as untrusted.

- **Never derive trust anchors from peer input.** `x509.CertificationPathFromCertificateChain` refuses to validate without an explicit trust anchor in `PathValidationConfig`, and `laravelpki.Service.ValidatePEMChain` anchors paths only in configured trust anchors.
- **Original signed bytes are preserved.** Decoded `Certificate`, `CertificationRequest`, and `AttributeCertificate` values retain their wire `tbs` and outer DER bytes (`SignedDER`), preventing re-encoding malleability between decode and signature verification.
- **Strict DER decoding only.** BER indefinite-length encodings (`0x80`) are rejected with `asn1.ErrDecode` across all DER decoders (`asn1.FromDER`, `asn1.FromDERExact`, `asn1.ExplodeDER`, and all X.509 parsers).
- **Standard cryptographic primitives only.** Cryptographic operations delegate to Go's standard library (`crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/sha256`, `crypto/sha512`) and `github.com/cloudflare/circl/sign/ed448`.

## Enforced resource limits

Every untrusted entry point enforces bounded memory and CPU work:

| Surface | Default bound | Behavior when exceeded |
| --- | --- | --- |
| PEM input size | `16 MiB` (`pem.DefaultMaxInputBytes`) | Returns `pem.ErrInputLimit` |
| PEM block count | `4096` (`pem.DefaultMaxBlocks`) | Returns `pem.ErrBlockLimit` |
| ASN.1 nesting depth | `64` (`asn1.DefaultMaxNestingDepth`) | Returns `asn1.ErrDepthLimit` |
| ASN.1 element count | `65536` (`asn1.DefaultMaxElements`) | Returns `asn1.ErrElementLimit` |
| ASN.1 element length | `16 MiB` (`asn1.DefaultMaxLength`) | Returns `asn1.ErrLengthLimit` |
| ASN.1 base-128 tag/OID octets | `9` (`asn1.DefaultMaxBase128Octets`) | Returns `asn1.ErrDecode` |
| StringPrep combining marks | `30` (`x501.MaxCombiningMarks`) | Returns `x501.ErrStringPrep` |
| ECDSA DER signature length | `173` bytes (`cryptotypes.MaxECSignatureDERLength`) | Returns `cryptotypes.ErrInvalidSignature` |
| Path builder search | `10` hops, `1000` visited nodes, `100` paths | Returns `x509.ErrPathBuilding` |
| NameConstraints comparisons | `65536` (`x509.MaxNameConstraintComparisons`) | Returns `x509.ErrPathValidation` |
| Policy tree size and steps | `5000` nodes, `262144` steps | Returns `x509.ErrPathValidation` |

Seven Go fuzz targets (`FuzzASN1Decode`, `FuzzPEMDecode`, `FuzzDNParse`, `FuzzCertificateDER`, `FuzzCSRDER`, `FuzzAttributeCertificateDER`, `FuzzPublicKeyInfoDER`) cover untrusted parsing paths with committed seed corpora under `testdata/fuzz/`.

## What the application must still do

- **Revocation checking (CRL / OCSP):** `spomky-labs/pki-framework` 1.6.4 and `laravel-go-pki` parse CRL distribution point extensions but do not fetch, parse, or evaluate CRLs or OCSP responses. If your threat model requires revocation checking, implement CRL or OCSP verification alongside path validation.
- **Hostname and identity matching:** RFC 5280 path validation verifies the certificate chain, constraints, policies, and validity window, not whether a leaf SAN matches a specific TLS hostname or application principal. Inspect `SubjectAlternativeName` or `Subject` after validation succeeds.
- **CSR subject and SAN authorization:** `TBSCertificateFromCSR` blocks forbidden CA extensions and requires an explicit allowlist, but your CA must still authorize the requested subject DN and SAN entries before signing.
- **Private key handling:** `laravelpki.Package.Register` adds `private_key`, `private_key_pem`, and `passphrase` to Laravel's `DontFlash` list so form errors do not echo secrets into sessions. Protect key storage, access control, and logging outside the package.
- **Keep hardened policy enabled:** use `x509.HardenedPathValidationConfig()` (or `PKI_HARDENED_POLICY=true` in `laravelpki`) in production so SHA-1, MD2/MD4/MD5, RSA < 2048 bits, and EC < 224 bits are rejected.
