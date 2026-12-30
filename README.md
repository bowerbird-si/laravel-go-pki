# laravel-go-pki

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-pki/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-pki/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-pki) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-pki/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20224%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`spomky-labs/pki-framework`](https://github.com/Spomky-Labs/pki-framework): ASN.1 DER, PEM, X.509 certificates, CSRs, attribute certificates, and certification-path validation.

It aims to produce the same output as the PHP package on Laravel for Go, and is tested against fixtures
that PHP itself generates.

**Status** Alpha (v0.1.0).

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-pki@v0.1.0
```

```go
package pki_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"math/big"
	"time"

	"github.com/bowerbird-si/laravel-go-pki"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/x501"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	// Generate throwaway ECDSA P-256 keys for a synthetic root CA and leaf.
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(rootKey)
	rootPub, _ := rootPriv.PublicKeyInfo()

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(leafKey)
	leafPub, _ := leafPriv.PublicKeyInfo()

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	validity := x509.NewValidity(now.Add(-time.Hour), now.Add(24*time.Hour))

	rootDN, _ := x501.NameFromString("CN=Example Root CA,O=Example Org,C=BE")
	leafDN, _ := x501.NameFromString("CN=app.example.test,O=Example Org,C=BE")

	rootCert, _ := x509.NewTBSCertificate(rootDN, rootPub, rootDN, validity).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(
			x509.NewBasicConstraints(true, true, nil),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)

	leafCert, _ := x509.NewTBSCertificate(leafDN, leafPub, rootDN, validity).
		WithSerialNumber(big.NewInt(2)).
		WithIssuerCertificate(rootCert).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)

	res, err := pki.ValidateTarget(
		leafCert,
		x509.NewCertificateBundle(rootCert),
		nil,
		x509.HardenedPathValidationConfig().WithDateTime(now),
	)
	fmt.Println(err == nil, res.Certificate().TBSCertificate().Subject().String())
	// Output: true cn=app.example.test,o=Example Org,c=BE
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [spomky-labs/pki-framework](https://github.com/Spomky-Labs/pki-framework) 1.7.0 (commit `1b1f82dcc32c`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 44 | 39 | 5 | 0 | 224 | 2026-12-30 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-pki/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- **`crypto.encrypted_pkcs8`** accepts bounded PBKDF2 inputs with AES-CBC or 3DES-CBC. Output uses AES-256-CBC.
- **`crypto.ml_dsa`** uses the RFC 9881 seed form for signing and public key derivation.
- **`crypto.pss`** verifies signatures with matching message and MGF1 hashes and a positive salt length. See [PHP 1.7 compatibility](docs/php-1-7.md).
- **BER indefinite-length encodings (`asn1.indefinite_length`):** rejected (`0x80` returns `asn1.ErrDecode`) across all DER decoders as strict-DER security hardening.
- **Explicit CSR extension allowlist (`x509.tbs_from_csr`):** `x509.TBSCertificateFromCSR` defaults to copying no untrusted extensions and rejects the 12 issuer-controlled OIDs in `x509.ForbiddenCSRExtensions` with `x509.ErrForbiddenExtension`.
- **Hardened validation preset:** `x509.HardenedPathValidationConfig()` (default in `laravelpki`) rejects SHA-1, RSA keys smaller than 2048 bits, and EC keys smaller than 224 bits; `x509.DefaultPathValidationConfig()` matches upstream PHP fixture defaults.

## Installation and configuration

Import the framework-free core packages directly (`asn1`, `pem`, `cryptotypes`, `x501`, `x509`, or the root `pki` facade), or register `laravelpki.New()` in a Laravel for Go application.

See the [guide](https://oss.bowerbird.si/go-pki/docs/) for configuration options, cookbook recipes, PHP migration notes, and security limits.

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-pki` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
52 tests · 224 PHP fixtures · 7 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-pki`](https://github.com/bowerbird-si/laravel-rust-pki): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [spomky-labs/pki-framework](https://github.com/Spomky-Labs/pki-framework). Ed448 signing and verification uses [cloudflare/circl](https://github.com/cloudflare/circl). Licence notices are in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
