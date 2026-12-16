# Migrating from PHP

Map classes, methods, exceptions, and validation defaults from spomky-labs/pki-framework 1.6.4 in PHP to laravel-go-pki in Go.

## Package mapping

| PHP namespace (`SpomkyLabs\Pki\...`) | Go package (`github.com/bowerbird-si/laravel-go-pki/...`) |
| --- | --- |
| `ASN1\...` | `asn1` |
| `CryptoEncoding\PEM`, `PEMBundle` | `pem` |
| `CryptoTypes\...`, `CryptoBridge\Crypto` | `cryptotypes` |
| `X501\...` | `x501` |
| `X509\...` | `x509` |
| Convenience entry points | Root package `pki` |
| Laravel integration | `laravelpki` |

## Common call pairs

### Parsing a PEM certificate and inspecting subject and extensions

PHP (`spomky-labs/pki-framework` 1.6.4):

```php
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X509\Certificate\Certificate;

$cert = Certificate::fromPEM(PEM::fromString($pemText));
$subject = $cert->tbsCertificate()->subject()->toString();
$isCA = $cert->tbsCertificate()->extensions()->basicConstraints()->isCA();
```

Go (`laravel-go-pki`):

```go
cert, err := pki.ParseCertificatePEM(pemText)
if err != nil {
	return err
}
subject := cert.TBSCertificate().Subject().String()
bc, ok := cert.TBSCertificate().Extensions().BasicConstraints()
isCA := ok && bc.IsCA()
```

### Validating a certification path

PHP (`spomky-labs/pki-framework` 1.6.4):

```php
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;

$path = CertificationPath::toTarget($leaf, $trustAnchors, $intermediates);
$result = $path->validate(PathValidationConfig::defaultConfig()->withDateTime($now));
```

Go (`laravel-go-pki`):

```go
cfg := x509.HardenedPathValidationConfig().WithDateTime(now)
res, err := pki.ValidateTarget(leaf, trustAnchors, intermediates, cfg)
```

## Exception to sentinel error mapping

| PHP exception | Go sentinel error (`errors.Is`) |
| --- | --- |
| `ASN1\Exception\DecodeException` | `asn1.ErrDecode`, `asn1.ErrDepthLimit`, `asn1.ErrElementLimit`, `asn1.ErrLengthLimit` |
| `UnexpectedValueException` (PEM) | `pem.ErrInvalidPEM`, `pem.ErrDecodeBase64`, `pem.ErrNoPEMBlocks`, `pem.ErrInputLimit`, `pem.ErrBlockLimit` |
| `X501\StringPrep\StringPreparationException` | `x501.ErrStringPrep` |
| `X509\CertificationPath\Exception\PathBuildingException` | `x509.ErrPathBuilding` |
| `X509\CertificationPath\Exception\PathValidationException` | `x509.ErrPathValidation` |
| `X509\AttributeCertificate\Validation\Exception\ACValidationException` | `x509.ErrACValidation` |
| `RuntimeException` (crypto) | `cryptotypes.ErrCrypto`, `cryptotypes.ErrUnsupportedAlgorithm`, `cryptotypes.ErrAlgorithmKeyMismatch` |

## Deliberate differences and migration traps

All 40 upstream abilities are `covered` at parity level `full` in [`parity.toml`](../parity.toml). Keep these Go-specific ergonomics and defaults in mind when migrating:

- **`TBSCertificateFromCSR` requires an explicit extension allowlist:** pass `nil` to copy no requested extensions from an untrusted CSR, or pass specific non-forbidden OIDs (for example `[]string{x509.OIDExtSubjectAltName}`). Requesting any OID in `x509.ForbiddenCSRExtensions` returns `x509.ErrForbiddenExtension`.
- **Two path validation presets:** `x509.DefaultPathValidationConfig()` mirrors upstream PHP defaults (allowing SHA-1 and smaller RSA keys for fixture parity). For production services and in `laravelpki`, `HardenedPathValidationConfig()` is recommended and enabled by default (`PKI_HARDENED_POLICY=true`).
- **Explicit errors instead of exceptions:** methods return `(T, error)` instead of throwing. Match categories with `errors.Is`.
- **Arbitrary-precision integers:** `brick/math` is replaced by Go's standard `math/big`.
- **No CRL parser or OCSP client:** upstream `spomky-labs/pki-framework` 1.6.4 implements CRL extensions (`CRLDistributionPoints`, `FreshestCRL`, `NoRevocationAvailable`) but no CRL parsing or revocation checking. Applications that require revocation status must add their own CRL or OCSP check.
