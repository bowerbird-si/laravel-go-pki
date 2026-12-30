// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package laravelpki

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/pem"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

// Config holds the Laravel for Go PKI configuration. [New] reads PKI_*
// environment variables first and then runs each configure callback.
type Config struct {
	// TrustAnchorsPEM is inline PEM containing one or more trusted root CA
	// certificates (PKI_TRUST_ANCHORS_PEM).
	TrustAnchorsPEM string
	// TrustAnchorsFile is a path to a PEM bundle of trusted root CA certificates
	// (PKI_TRUST_ANCHORS_FILE). Relative paths resolve against BasePath.
	TrustAnchorsFile string
	// TrustAnchors supplies programmatic root CA certificates in addition to
	// TrustAnchorsPEM and TrustAnchorsFile.
	TrustAnchors []*x509.Certificate
	// BasePath resolves relative certificate bundle paths against the app root.
	BasePath string

	// HardenedPolicy enables HardenedPathValidationConfig defaults (no SHA-1,
	// RSA >= 2048 bits, EC >= 224 bits; PKI_HARDENED_POLICY, default true).
	HardenedPolicy bool
	// MaxPathLength sets the RFC 5280 maximum intermediate chain length
	// (PKI_MAX_PATH_LENGTH, default 3).
	MaxPathLength int
	// MaxCertificates bounds the peer chain including the target.
	MaxCertificates int
	// MaxTrustAnchors bounds the combined trust store.
	MaxTrustAnchors int
	// AllowLegacyV1Intermediates permits v1/v2 intermediate CA certificates
	// (PKI_ALLOW_LEGACY_V1_CA, default false).
	AllowLegacyV1Intermediates bool
	// AdditionalCriticalExtensions declares critical extension OIDs handled by
	// the application (PKI_ADDITIONAL_CRITICAL_EXTENSIONS, comma-separated).
	AdditionalCriticalExtensions []string

	// ASN1Limits bounds untrusted DER parsing (PKI_MAX_ASN1_DEPTH,
	// PKI_MAX_ASN1_ELEMENTS, PKI_MAX_ASN1_LENGTH).
	ASN1Limits asn1.Limits
	// PEMLimits bounds untrusted PEM parsing (PKI_MAX_PEM_BYTES, PKI_MAX_PEM_BLOCKS).
	PEMLimits pem.Limits

	// Crypto overrides the default stdlib/circl cryptographic engine.
	Crypto cryptotypes.Crypto
	// Now overrides the validation clock (useful in deterministic tests).
	Now func() time.Time
}

// DefaultConfig returns secure PKI defaults for Laravel for Go applications.
func DefaultConfig() Config {
	return Config{
		HardenedPolicy:  true,
		MaxPathLength:   x509.DefaultMaxPathLength,
		MaxCertificates: 100,
		MaxTrustAnchors: pem.DefaultMaxBlocks,
		ASN1Limits:      asn1.DefaultLimits(),
		PEMLimits:       pem.DefaultLimits(),
	}
}

func (c *Config) readFrom(env *config.Env) {
	if env == nil {
		return
	}
	c.TrustAnchorsPEM = env.String("PKI_TRUST_ANCHORS_PEM", c.TrustAnchorsPEM)
	c.TrustAnchorsFile = env.String("PKI_TRUST_ANCHORS_FILE", c.TrustAnchorsFile)
	c.HardenedPolicy = env.Bool("PKI_HARDENED_POLICY", c.HardenedPolicy)
	c.MaxTrustAnchors = env.Int("PKI_MAX_TRUST_ANCHORS", c.MaxTrustAnchors)
	c.MaxCertificates = env.Int("PKI_MAX_CERTIFICATES", c.MaxCertificates)
	c.MaxPathLength = env.Int("PKI_MAX_PATH_LENGTH", c.MaxPathLength)
	c.AllowLegacyV1Intermediates = env.Bool("PKI_ALLOW_LEGACY_V1_CA", c.AllowLegacyV1Intermediates)
	if raw := strings.TrimSpace(env.String("PKI_ADDITIONAL_CRITICAL_EXTENSIONS", "")); raw != "" {
		var oids []string
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				oids = append(oids, p)
			}
		}
		c.AdditionalCriticalExtensions = oids
	}
	c.ASN1Limits.MaxNestingDepth = env.Int("PKI_MAX_ASN1_DEPTH", c.ASN1Limits.MaxNestingDepth)
	c.ASN1Limits.MaxElements = env.Int("PKI_MAX_ASN1_ELEMENTS", c.ASN1Limits.MaxElements)
	c.ASN1Limits.MaxLength = env.Int("PKI_MAX_ASN1_LENGTH", c.ASN1Limits.MaxLength)
	c.PEMLimits.MaxInputBytes = env.Int("PKI_MAX_PEM_BYTES", c.PEMLimits.MaxInputBytes)
	c.PEMLimits.MaxBlocks = env.Int("PKI_MAX_PEM_BLOCKS", c.PEMLimits.MaxBlocks)
}

// Validate checks that configuration bounds and extension OIDs are valid.
func (c Config) Validate() error {
	if c.MaxTrustAnchors < 1 {
		return errors.New("MaxTrustAnchors must be positive")
	}
	if c.MaxCertificates < 1 {
		return errors.New("MaxCertificates must be positive")
	}
	if c.MaxPathLength < 0 {
		return errors.New("MaxPathLength must not be negative")
	}
	if c.ASN1Limits.MaxNestingDepth < 0 {
		return errors.New("ASN1Limits.MaxNestingDepth must not be negative")
	}
	if c.ASN1Limits.MaxElements < 0 {
		return errors.New("ASN1Limits.MaxElements must not be negative")
	}
	if c.ASN1Limits.MaxLength < 0 {
		return errors.New("ASN1Limits.MaxLength must not be negative")
	}
	if c.PEMLimits.MaxInputBytes < 0 {
		return errors.New("PEMLimits.MaxInputBytes must not be negative")
	}
	if c.PEMLimits.MaxBlocks < 0 {
		return errors.New("PEMLimits.MaxBlocks must not be negative")
	}
	for _, oid := range c.AdditionalCriticalExtensions {
		if _, err := asn1.NewObjectIdentifier(oid); err != nil {
			return fmt.Errorf("invalid critical extension OID %q: %w", oid, err)
		}
	}
	return nil
}

func (c Config) loadTrustAnchors() (*x509.CertificateBundle, error) {
	if len(c.TrustAnchors) > c.MaxTrustAnchors {
		return nil, fmt.Errorf("%w: too many trust anchors", pem.ErrBlockLimit)
	}
	certs := slices.Clone(c.TrustAnchors)
	limits := c.PEMLimits
	if limits.MaxBlocks <= 0 || limits.MaxBlocks == pem.DefaultMaxBlocks {
		limits.MaxBlocks = c.MaxTrustAnchors
	}
	if strings.TrimSpace(c.TrustAnchorsPEM) != "" {
		if len(certs) >= c.MaxTrustAnchors {
			return nil, fmt.Errorf("%w: too many trust anchors", pem.ErrBlockLimit)
		}
		limits.MaxBlocks = min(limits.MaxBlocks, c.MaxTrustAnchors-len(certs))
		b, err := pem.BundleFromStringWithLimits(c.TrustAnchorsPEM, limits)
		if err != nil {
			return nil, fmt.Errorf("parse TrustAnchorsPEM: %w", err)
		}
		cb, err := x509.CertificateBundleFromPEMBundle(b)
		if err != nil {
			return nil, fmt.Errorf("decode TrustAnchorsPEM certificates: %w", err)
		}
		certs = append(certs, cb.All()...)
	}
	if strings.TrimSpace(c.TrustAnchorsFile) != "" {
		path := c.TrustAnchorsFile
		if !filepath.IsAbs(path) && c.BasePath != "" {
			path = filepath.Join(c.BasePath, path)
		}
		if len(certs) >= c.MaxTrustAnchors {
			return nil, fmt.Errorf("%w: too many trust anchors", pem.ErrBlockLimit)
		}
		limits.MaxBlocks = min(limits.MaxBlocks, c.MaxTrustAnchors-len(certs))
		b, err := pem.BundleFromFileWithLimits(path, limits)
		if err != nil {
			return nil, fmt.Errorf("read TrustAnchorsFile %q: %w", path, err)
		}
		cb, err := x509.CertificateBundleFromPEMBundle(b)
		if err != nil {
			return nil, fmt.Errorf("decode TrustAnchorsFile %q certificates: %w", path, err)
		}
		certs = append(certs, cb.All()...)
	}
	return x509.NewCertificateBundle(certs...), nil
}
