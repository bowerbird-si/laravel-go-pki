// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package pki

import (
	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/pem"
	"github.com/bowerbird-si/laravel-go-pki/x501"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

// Version is the semantic version of this module.
const Version = "0.1.0"

// ParsePEM decodes the first RFC 7468 PEM block in input.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoEncoding\PEM::fromString().
func ParsePEM(input string) (*pem.PEM, error) {
	return pem.FromString(input)
}

// ParsePEMBundle decodes all RFC 7468 PEM blocks in input.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoEncoding\PEMBundle::fromString().
func ParsePEMBundle(input string) (*pem.Bundle, error) {
	return pem.BundleFromString(input)
}

// DecodeDER decodes an ASN.1 DER element using default security limits.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Element::fromDER().
func DecodeDER(data []byte) (asn1.Unspecified, error) {
	return asn1.FromDERExact(data)
}

// ParseDN parses an RFC 2253 / RFC 4514 distinguished name string.
//
// PHP equivalent: SpomkyLabs\Pki\X501\ASN1\Name::fromString().
func ParseDN(dn string) (*x501.Name, error) {
	return x501.NameFromString(dn)
}

// ParseCertificatePEM decodes a PEM-encoded X.509 certificate.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Certificate::fromPEM().
func ParseCertificatePEM(input string) (*x509.Certificate, error) {
	p, err := pem.FromString(input)
	if err != nil {
		return nil, err
	}
	return x509.CertificateFromPEM(p)
}

// ParseCertificateDER decodes a DER-encoded X.509 certificate.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Certificate::fromDER().
func ParseCertificateDER(der []byte) (*x509.Certificate, error) {
	return x509.CertificateFromDER(der)
}

// ParseCSRPEM decodes a PEM-encoded PKCS#10 certification request.
//
// PHP equivalent: SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest::fromPEM().
func ParseCSRPEM(input string) (*x509.CertificationRequest, error) {
	p, err := pem.FromString(input)
	if err != nil {
		return nil, err
	}
	return x509.CertificationRequestFromPEM(p)
}

// ParseAttributeCertificatePEM decodes a PEM-encoded RFC 5755 attribute certificate.
//
// PHP equivalent: SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate::fromPEM().
func ParseAttributeCertificatePEM(input string) (*x509.AttributeCertificate, error) {
	p, err := pem.FromString(input)
	if err != nil {
		return nil, err
	}
	return x509.AttributeCertificateFromPEM(p)
}

// ParsePublicKeyPEM decodes a PEM-encoded SubjectPublicKeyInfo or RSA public key.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo::fromPEM().
func ParsePublicKeyPEM(input string) (*cryptotypes.PublicKeyInfo, error) {
	p, err := pem.FromString(input)
	if err != nil {
		return nil, err
	}
	return cryptotypes.PublicKeyInfoFromPEM(p)
}

// ParsePrivateKeyPEM decodes a PEM-encoded PKCS#8, RSA, or EC private key.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo::fromPEM().
func ParsePrivateKeyPEM(input string) (*cryptotypes.PrivateKeyInfo, error) {
	p, err := pem.FromString(input)
	if err != nil {
		return nil, err
	}
	return cryptotypes.PrivateKeyInfoFromPEM(p)
}

// ValidateTarget builds the shortest path from trustAnchors through optional
// intermediates to target and runs RFC 5280 §6.1 path validation against cfg.
//
// PHP equivalent: CertificationPath::toTarget(...)->validate($config).
func ValidateTarget(
	target *x509.Certificate,
	trustAnchors, intermediates *x509.CertificateBundle,
	cfg *x509.PathValidationConfig,
) (*x509.PathValidationResult, error) {
	path, err := x509.BuildCertificationPathToTarget(target, trustAnchors, intermediates)
	if err != nil {
		return nil, err
	}
	return path.Validate(cfg, nil)
}
