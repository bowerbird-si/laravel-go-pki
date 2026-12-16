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
