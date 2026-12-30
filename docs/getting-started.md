# Getting started

Install laravel-go-pki, validate a synthetic certificate chain with the core packages, and register the Laravel for Go service provider.

## Prerequisites

- Go 1.27 or newer (`go version`).
- For the `laravelpki` adapter, a Laravel for Go `v0.7.0` application. The core packages (`asn1`, `pem`, `cryptotypes`, `x501`, `x509`, and the root facade) do not import `go.laravel.com`.

## Installation

Add the module to your Go workspace:

```shellscript
go get github.com/bowerbird-si/laravel-go-pki@v0.1.0
```

## Quick start (framework-free core)

Generate throwaway synthetic ECDSA P-256 keys, issue a root CA and a leaf certificate, and validate the chain under `HardenedPathValidationConfig`. The same code lives in [`example_test.go`](../example_test.go) and runs in CI.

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

func Example() {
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

## Laravel for Go setup

Register `laravelpki.New` in your `laravel.Options.Packages` slice. It reads `PKI_*` environment variables first, runs any configure callbacks you pass, loads your trust anchors, registers `*laravelpki.Service`, and adds private key field names (`private_key`, `private_key_pem`, `passphrase`) to `DontFlash`.

```go
pkg := laravelpki.New(func(cfg *laravelpki.Config) {
	cfg.TrustAnchorsFile = "certs/root-ca.pem"
	cfg.HardenedPolicy = true
	cfg.MaxPathLength = 3
})
```

Inside a request handler, fetch the immutable service with `laravelpki.From(req.Context())`:

```go
svc := laravelpki.From(req.Context())
res, err := svc.ValidatePEMChain(chainPEM)
```

If `ValidatePEMChain` returns an error, inspect it with `errors.Is(err, x509.ErrPathValidation)` or `errors.Is(err, pem.ErrInvalidPEM)`. See [Certificates and path validation](certificates-and-validation.md#laravel-for-go-configuration) for all `PKI_*` environment variables.

## Next

- Read [ASN.1, PEM, and crypto types](asn1-and-pem.md) to work with raw DER structures, keys, and signatures.
- Read [Certificates and path validation](certificates-and-validation.md) for X.509 extensions, CSRs, attribute certificates, and validation policies.
- Read the [Cookbook](cookbook.md) for end-to-end recipes.
