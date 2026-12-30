// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package laravelpki

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/pem"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

// Package installs PKI parsing and X.509 certification-path validation services
// into a Laravel for Go v0.7.0 application.
type Package struct {
	configure []func(*Config)
}

var _ laravel.Package = (*Package)(nil)

// New returns a [*Package]. Each configure callback runs in order after PKI_*
// environment variables are loaded.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates configuration, loads configured trust anchors, registers
// the immutable [*Service], and prevents private key form fields from being
// flashed back into sessions.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelpki: package is nil; construct it with New")
	}
	cfg := DefaultConfig()
	cfg.readFrom(app.Env())
	if err := app.Env().Err(); err != nil {
		return fmt.Errorf("laravelpki: %w", err)
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}
	cfg.BasePath = cmp.Or(cfg.BasePath, app.Config().App.BasePath)
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("laravelpki: %w", err)
	}
	anchors, err := cfg.loadTrustAnchors()
	if err != nil {
		return fmt.Errorf("laravelpki: %w", err)
	}
	engine := cfg.Crypto
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	svc := &Service{
		config:  cfg,
		anchors: anchors,
		crypto:  engine,
		now:     nowFn,
	}
	app.Services(svc)
	app.Errors(web.Errors{
		DontFlash: []string{
			"private_key",
			"private_key_pem",
			"passphrase",
		},
	})
	return nil
}

// Service provides immutable, application-configured PKI parsing and validation.
type Service struct {
	config  Config
	anchors *x509.CertificateBundle
	crypto  cryptotypes.Crypto
	now     func() time.Time
}

// From returns the application's registered [*Service].
// Like [laravel.ServicesOf], From panics when ctx has no application with
// [Package] registered.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// ConfigFrom returns a copy of the application's validated [Config].
func ConfigFrom(ctx context.Context) Config {
	return From(ctx).config
}

// TrustAnchors returns the configured root CA trust store.
func (s *Service) TrustAnchors() *x509.CertificateBundle {
	return s.anchors
}

// PathValidationConfig builds a fresh [*x509.PathValidationConfig] stamped with
// the current service clock and configured policy settings.
func (s *Service) PathValidationConfig() *x509.PathValidationConfig {
	var cfg *x509.PathValidationConfig
	if s.config.HardenedPolicy {
		cfg = x509.HardenedPathValidationConfig()
	} else {
		cfg = x509.DefaultPathValidationConfig()
	}
	cfg = cfg.
		WithDateTime(s.now()).
		WithMaxLength(s.config.MaxPathLength).
		WithLegacyV1IntermediatesTrusted(s.config.AllowLegacyV1Intermediates)
	if len(s.config.AdditionalCriticalExtensions) > 0 {
		cfg = cfg.WithAdditionalCriticalExtensions(s.config.AdditionalCriticalExtensions...)
	}
	return cfg
}

// ParseCertificatePEM parses a single PEM certificate within configured limits.
func (s *Service) ParseCertificatePEM(input string) (*x509.Certificate, error) {
	p, err := pem.FromStringWithLimits(input, s.config.PEMLimits)
	if err != nil {
		return nil, err
	}
	if p.Type() != pem.TypeCertificate {
		return nil, fmt.Errorf("%w: expected CERTIFICATE PEM block", x509.ErrInvalidCertificate)
	}
	return x509.CertificateFromDERWithLimits(p.Data(), s.config.ASN1Limits)
}

// ParseCSRPEM parses a PKCS#10 PEM certification request within configured limits.
func (s *Service) ParseCSRPEM(input string) (*x509.CertificationRequest, error) {
	p, err := pem.FromStringWithLimits(input, s.config.PEMLimits)
	if err != nil {
		return nil, err
	}
	if p.Type() != pem.TypeCertificateRequest {
		return nil, fmt.Errorf("%w: expected CERTIFICATE REQUEST PEM block", x509.ErrInvalidCSR)
	}
	return x509.CertificationRequestFromDERWithLimits(p.Data(), s.config.ASN1Limits)
}

// ParseAttributeCertificatePEM parses an RFC 5755 PEM attribute certificate within configured limits.
func (s *Service) ParseAttributeCertificatePEM(input string) (*x509.AttributeCertificate, error) {
	p, err := pem.FromStringWithLimits(input, s.config.PEMLimits)
	if err != nil {
		return nil, err
	}
	if p.Type() != pem.TypeAttributeCertificate {
		return nil, fmt.Errorf("%w: expected ATTRIBUTE CERTIFICATE PEM block", x509.ErrInvalidAttributeCert)
	}
	return x509.AttributeCertificateFromDERWithLimits(p.Data(), s.config.ASN1Limits)
}

// ValidateCertificate tries paths shortest first and returns the first valid result.
func (s *Service) ValidateCertificate(target *x509.Certificate, intermediates *x509.CertificateBundle) (*x509.PathValidationResult, error) {
	if s.anchors == nil || s.anchors.Len() == 0 {
		return nil, fmt.Errorf("%w: no trust anchors configured", x509.ErrPathValidation)
	}
	if intermediates != nil && intermediates.Len() >= s.config.MaxCertificates {
		return nil, fmt.Errorf("%w: too many peer certificates (maximum %d)", x509.ErrPathBuilding, s.config.MaxCertificates)
	}
	return x509.ValidatePathsToTarget(target, s.anchors, intermediates, s.PathValidationConfig(), s.crypto)
}

// ValidatePEMChain parses a peer-supplied PEM bundle (leaf first, followed by
// optional intermediates) and validates the leaf against the configured trust store.
func (s *Service) ValidatePEMChain(chainPEM string) (*x509.PathValidationResult, error) {
	limits := s.config.PEMLimits
	if limits.MaxBlocks <= 0 || limits.MaxBlocks > s.config.MaxCertificates {
		limits.MaxBlocks = s.config.MaxCertificates
	}
	bundle, err := pem.BundleFromStringWithLimits(chainPEM, limits)
	if errors.Is(err, pem.ErrBlockLimit) {
		return nil, fmt.Errorf("%w: too many peer certificate blocks: %w", x509.ErrPathBuilding, err)
	}
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, p := range bundle.All() {
		if p.Type() != pem.TypeCertificate {
			continue
		}
		c, err := x509.CertificateFromDERWithLimits(p.Data(), s.config.ASN1Limits)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: no certificates in PEM chain", x509.ErrInvalidCertificate)
	}
	var inters *x509.CertificateBundle
	if len(certs) > 1 {
		inters = x509.NewCertificateBundle(certs[1:]...)
	}
	return s.ValidateCertificate(certs[0], inters)
}

// ValidateCSR verifies a PEM-encoded CSR's proof-of-possession signature.
func (s *Service) ValidateCSR(csrPEM string) (*x509.CertificationRequest, error) {
	csr, err := s.ParseCSRPEM(csrPEM)
	if err != nil {
		return nil, err
	}
	ok, err := csr.Verify(s.crypto)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: CSR signature verification failed", x509.ErrInvalidCSR)
	}
	return csr, nil
}

// DecodeDER decodes an ASN.1 DER element within the configured ASN.1 limits.
func (s *Service) DecodeDER(der []byte) (asn1.Unspecified, error) {
	return asn1.FromDERExactWithLimits(der, s.config.ASN1Limits)
}
