# ASN.1, PEM, and crypto types

Decode and encode strict X.690 DER elements, RFC 7468 PEM bundles, asymmetric keys, algorithm identifiers, and cryptographic signatures.

## ASN.1 DER encoding and decoding

Package `asn1` implements X.690 Distinguished Encoding Rules (DER) for universal, application, context-specific, and private classes.

Decode untrusted DER bytes with `asn1.FromDERExact` (rejects trailing bytes) or `asn1.FromDER` (returns the next element and offset):

```go
el, err := asn1.FromDERExact(derBytes)
if err != nil {
	return err
}
seq, err := el.AsSequence()
if err != nil {
	return err
}
```

### Supported ASN.1 types

- **Primitives:** `Boolean`, `Integer` (arbitrary-precision `math/big`), `BitString`, `OctetString`, `Null`, `ObjectIdentifier`, `RelativeOID`, `ObjectDescriptor`, `Real` (binary, NR1–NR3 decimal, zero, and special values), `Enumerated`, `UTCTime` (RFC 5280 century pivot at 50), and `GeneralizedTime`.
- **Strings:** `UTF8String`, `NumericString`, `PrintableString`, `T61String`, `VideotexString`, `IA5String`, `GraphicString`, `VisibleString`, `GeneralString`, `UniversalString`, `CharacterString`, `BMPString`, and `ConstructedString`.
- **Constructed and tagged:** `Sequence`, `Set` (with `SortedSet` and `SortedSetOf` DER sorting), `ExplicitlyTagged`, `ImplicitlyTagged`, `DERTagged`, `DERData`, and `Flags`.

### Strict DER validation and bounds

Every DER decode enforces X.690 canonical rules and rejects BER indefinite-length encodings (`0x80`), non-minimal length encodings, non-minimal high-tag-number base-128 encodings, non-minimal integers, invalid `BitString` padding, and calendar rollovers in `UTCTime` or `GeneralizedTime`.

Default bounds (`asn1.DefaultLimits()`):

| Field | Default | Error sentinel when exceeded |
| --- | --- | --- |
| `MaxNestingDepth` | `64` | `asn1.ErrDepthLimit` |
| `MaxElements` | `65536` | `asn1.ErrElementLimit` |
| `MaxLength` | `16 MiB` (`16777216`) | `asn1.ErrLengthLimit` |
| `MaxBase128Octets` | `9` | `asn1.ErrDecode` |

Use `asn1.FromDERExactWithLimits(data, limits)` when parsing tighter untrusted payloads.

## PEM encoding and decoding

Package `pem` parses and encodes RFC 7468 PEM blocks with a linear-time scanner (no backtracking regexes) and strict base64 validation. Encoded output wraps base64 lines at 64 characters with `\n`.

```go
block, err := pem.FromString(pemText)
if err != nil {
	return err
}
fmt.Println(block.Type(), len(block.Data()))

bundle, err := pem.BundleFromString(chainText)
if err != nil {
	return err
}
for _, b := range bundle.All() {
	fmt.Println(b.Type())
}
```

Default bounds (`pem.DefaultLimits()`):

| Field | Default | Error sentinel when exceeded |
| --- | --- | --- |
| `MaxInputBytes` | `16 MiB` (`16777216`) | `pem.ErrInputLimit` |
| `MaxBlocks` | `4096` | `pem.ErrBlockLimit` |

Common PEM types are exported as constants (`pem.TypeCertificate`, `pem.TypeCertificateRequest`, `pem.TypeAttributeCertificate`, `pem.TypePublicKey`, `pem.TypePrivateKey`, `pem.TypeRSAPrivateKey`, `pem.TypeECPrivateKey`).

## Keys, algorithms, and signatures

Package `cryptotypes` handles RFC 5280 `AlgorithmIdentifier`, `SubjectPublicKeyInfo` (`PublicKeyInfo`), PKCS#8 v1 and RFC 5958 v2 `PrivateKeyInfo`, RSA and EC public/private keys, RFC 8410 Ed25519/Ed448/X25519/X448 keys, and `Signature`.

### Cryptographic backend

`cryptotypes.DefaultCrypto()` delegates all cryptographic operations to Go's standard library (`crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/sha256`, `crypto/sha512`) plus `github.com/cloudflare/circl/sign/ed448` for Ed448 signing and verification. No cryptographic primitive is implemented by hand.

### Key conversion with Go stdlib

Convert between Go standard library keys and `cryptotypes`:

```go
privInfo, err := cryptotypes.PrivateKeyInfoFromStdlib(ecdsaKey)
if err != nil {
	return err
}
pubInfo, err := privInfo.PublicKeyInfo()
if err != nil {
	return err
}
```

`PublicKeyInfo.KeyIdentifier()` computes the RFC 5280 §4.2.1.2 SHA-1 key identifier over the `subjectPublicKey` bit string.

### Signature algorithm matching

Signing and verification check that the signature algorithm matches the key algorithm before calling the underlying crypto primitive. Mismatched pairs return `cryptotypes.ErrAlgorithmKeyMismatch`. ECDSA signatures are validated as canonical DER `SEQUENCE { r INTEGER, s INTEGER }` bounded by `cryptotypes.MaxECSignatureDERLength` (`173` bytes).
