# PHP 1.7 compatibility

The fixture source is `spomky-labs/pki-framework` 1.7.0. Two existing PKCS#8 fixtures changed from 1.6.4 because PHP now derives the Ed25519 and Ed448 public key identifiers. The suite adds 17 host checks, one RSA-PSS certificate and two synthetic X25519 and X448 test keys.

## Import and export keys

Pass a PEM block and password bytes to `cryptotypes.PrivateKeyInfoFromEncryptedPEM`. For encrypted PKCS#8 output use `cryptotypes.EncryptPrivateKeyInfo`. Call `Encode` explicitly to export private PEM text. Ordinary formatting redacts it.

Both ports read PBES2 with PBKDF2 and AES-128, AES-192, AES-256 or 3DES in CBC mode. Legacy PEM encryption headers are import-only. Single DES and RC2 are outside the shared cipher set. Output uses AES-256-CBC, a fresh 16-byte IV and salt, and 100,000 iterations of PBKDF2-HMAC-SHA256.

PBKDF2 accepts HMAC with SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512. To bound derivation work, the ports accept 1 to 1,000,000 iterations and 1 to 1,024 salt bytes. An explicit key length must equal the cipher key size. Invalid envelopes and wrong passwords return a generic decryption error.

## Sign and verify

Use `cryptotypes.NewMLDSAPrivateKey` with a 32-byte seed and the ML-DSA-44, 65 or 87 identifier. The implementation uses Go 1.27’s `crypto/mldsa`. Both ports use the RFC 9881 seed form supported by both backends. Algorithm parameters must be absent, including on keys where PHP tolerates deprecated parameters. Expanded and combined private keys cannot be used for signing or derivation.

Use `AlgorithmIdentifier.PSSParameters` to inspect RSA-PSS parameters. Verification requires MGF1 with the message hash, trailer field 1 and 1 to 16,384 salt bytes. An omitted salt field defaults to 20 bytes. Go interprets zero as automatic detection, so both ports reject explicit zero. PSS key restrictions apply to the hash and minimum salt length. PSS signing is outside this API. Both path presets allow ML-DSA and RSA-PSS. PSS with SHA-1 also requires SHA-1 with RSA in the allowlist, so the hardened preset refuses it.

## Validate a certificate

Use `HostNameMatcher` separately from path validation. Legacy common-name fallback is opt-in. Subject email addresses are checked when the subject alternative name extension is missing. Enable the email option to check them even when the extension exists. The path options for constraining common-name hosts and subject email addresses also default to off. Leave trust-anchor enforcement unset for PHP’s original behavior, or explicitly enable or disable anchor constraints. Use `UserConstrainedPolicies` for policies in the trust anchor’s domain. Attribute certificate object-digest checking is opt-in.

Both ports represent some attribute values as generic X.501 or ASN.1 values. Like the PHP package, they expose CRL distribution points and can round-trip CRLs as DER. They do not issue CRLs or check revocation.

## Input limits and evaluation time

The Laravel adapter accepts up to 100 peer certificates including the leaf. Set `PKI_MAX_CERTIFICATES` to change this limit. The configured trust store has a separate limit of 4,096 certificates (`PKI_MAX_TRUST_ANCHORS`). The adapter tries candidate paths shortest first, sharing 256 signature checks, 65,536 same-type name comparisons weighted by directory depth, 5,000 policy nodes and 262,144 policy steps across the call. If all paths fail, it reports the first error.

PHP accepts an empty CSR `extensionRequest`. This port requires at least one extension when the attribute is present, in keeping with the ASN.1 size constraint on Extensions. Omit the attribute to request none.

OID and relative OID content is limited to 1,024 bytes. Decimal REAL text is limited to 256 bytes. RSA verification accepts at most 8,192 modulus bits and odd public exponents from 3 through 2,147,483,647.

Rust verifies secp256k1 ECDSA signatures. The Go backend does not support this curve. Both ports evaluate certificate paths at validation time unless a time is supplied. Attribute certificate validation uses one evaluation time for both paths and requires a holder identifier even when checking an object digest.
