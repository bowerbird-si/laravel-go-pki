// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package x509

import (
	"crypto"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"

	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/x501"
)

// Path builder bounds matching upstream CertificationPathBuilder.
const (
	MaxBuilderPathLength   = 10
	MaxBuilderPaths        = 100
	MaxBuilderVisitedNodes = 1000
)

// Default and hardened key strength floors matching upstream PathValidationConfig.
const (
	DefaultMinimumRSAKeySize  = 1024
	HardenedMinimumRSAKeySize = 2048
	DefaultMinimumECKeySize   = 160
	HardenedMinimumECKeySize  = 224
	DefaultMaxPathLength      = 3
)

// DefaultAllowedSignatureAlgorithms matches upstream
// PathValidationConfig::DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS (excludes MD2/MD4/MD5).
var DefaultAllowedSignatureAlgorithms = []string{
	cryptotypes.OIDSHA1WithRSAEncryption,
	cryptotypes.OIDSHA224WithRSAEncryption,
	cryptotypes.OIDSHA256WithRSAEncryption,
	cryptotypes.OIDSHA384WithRSAEncryption,
	cryptotypes.OIDSHA512WithRSAEncryption,
	cryptotypes.OIDECDSAWithSHA1,
	cryptotypes.OIDECDSAWithSHA224,
	cryptotypes.OIDECDSAWithSHA256,
	cryptotypes.OIDECDSAWithSHA384,
	cryptotypes.OIDECDSAWithSHA512,
	cryptotypes.OIDEd25519,
	cryptotypes.OIDEd448,
	cryptotypes.OIDRSASSAPSSEncryption,
	cryptotypes.OIDMLDSA44,
	cryptotypes.OIDMLDSA65,
	cryptotypes.OIDMLDSA87,
}

// HardenedAllowedSignatureAlgorithms excludes SHA-1 in addition to MD2/MD4/MD5.
var HardenedAllowedSignatureAlgorithms = []string{
	cryptotypes.OIDSHA224WithRSAEncryption,
	cryptotypes.OIDSHA256WithRSAEncryption,
	cryptotypes.OIDSHA384WithRSAEncryption,
	cryptotypes.OIDSHA512WithRSAEncryption,
	cryptotypes.OIDECDSAWithSHA224,
	cryptotypes.OIDECDSAWithSHA256,
	cryptotypes.OIDECDSAWithSHA384,
	cryptotypes.OIDECDSAWithSHA512,
	cryptotypes.OIDEd25519,
	cryptotypes.OIDEd448,
	cryptotypes.OIDRSASSAPSSEncryption,
	cryptotypes.OIDMLDSA44,
	cryptotypes.OIDMLDSA65,
	cryptotypes.OIDMLDSA87,
}

var processedCertExtensions = []string{
	OIDExtBasicConstraints,
	OIDExtKeyUsage,
	OIDExtCertificatePolicies,
	OIDExtPolicyMappings,
	OIDExtPolicyConstraints,
	OIDExtInhibitAnyPolicy,
	OIDExtNameConstraints,
	OIDExtSubjectAltName,
}

// PathValidationConfig configures RFC 5280 §6.1 certification path validation.
//
// PHP equivalent: SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig.
type PathValidationConfig struct {
	anchorConstraints            *bool
	constrainEmail, constrainCN  bool
	dateTime                     time.Time
	maxLength                    int
	policySet                    []string
	trustAnchor                  *Certificate
	allowedSignatureAlgorithms   []string
	minimumRSAKeySize            int
	minimumECKeySize             int
	policyMappingInhibit         bool
	explicitPolicy               bool
	anyPolicyInhibit             bool
	additionalCriticalExtensions []string
	legacyV1IntermediatesTrusted bool
}

// DefaultPathValidationConfig returns the default validation configuration
// (current UTC time, maxLength 3, anyPolicy, DefaultAllowedSignatureAlgorithms,
// RSA >= 1024 bits, EC >= 160 bits, legacy v1 intermediates untrusted).
//
// PHP equivalent: PathValidationConfig::defaultConfig().
func DefaultPathValidationConfig() *PathValidationConfig {
	return &PathValidationConfig{
		dateTime:                   time.Now().UTC(),
		maxLength:                  DefaultMaxPathLength,
		policySet:                  []string{OIDAnyPolicy},
		allowedSignatureAlgorithms: slices.Clone(DefaultAllowedSignatureAlgorithms),
		minimumRSAKeySize:          DefaultMinimumRSAKeySize,
		minimumECKeySize:           DefaultMinimumECKeySize,
	}
}

// HardenedPathValidationConfig returns a config using hardened signature
// algorithms (no SHA-1), RSA >= 2048 bits, and EC >= 224 bits.
func HardenedPathValidationConfig() *PathValidationConfig {
	return DefaultPathValidationConfig().
		WithAllowedSignatureAlgorithms(HardenedAllowedSignatureAlgorithms...).
		WithMinimumRSAKeySize(HardenedMinimumRSAKeySize).
		WithMinimumECKeySize(HardenedMinimumECKeySize)
}

func (c *PathValidationConfig) clone() *PathValidationConfig {
	cp := *c
	cp.policySet = slices.Clone(c.policySet)
	cp.allowedSignatureAlgorithms = slices.Clone(c.allowedSignatureAlgorithms)
	cp.additionalCriticalExtensions = slices.Clone(c.additionalCriticalExtensions)
	return &cp
}

func (c *PathValidationConfig) WithDateTime(t time.Time) *PathValidationConfig {
	cp := c.clone()
	cp.dateTime = t.UTC()
	return cp
}

func (c *PathValidationConfig) WithMaxLength(n int) *PathValidationConfig {
	cp := c.clone()
	cp.maxLength = n
	return cp
}

func (c *PathValidationConfig) WithTrustAnchor(ca *Certificate) *PathValidationConfig {
	cp := c.clone()
	cp.trustAnchor = ca
	return cp
}

func (c *PathValidationConfig) WithPolicySet(oids ...string) *PathValidationConfig {
	cp := c.clone()
	cp.policySet = slices.Clone(oids)
	return cp
}

func (c *PathValidationConfig) WithPolicyMappingInhibit(flag bool) *PathValidationConfig {
	cp := c.clone()
	cp.policyMappingInhibit = flag
	return cp
}

func (c *PathValidationConfig) WithExplicitPolicy(flag bool) *PathValidationConfig {
	cp := c.clone()
	cp.explicitPolicy = flag
	return cp
}

func (c *PathValidationConfig) WithAnyPolicyInhibit(flag bool) *PathValidationConfig {
	cp := c.clone()
	cp.anyPolicyInhibit = flag
	return cp
}

func (c *PathValidationConfig) WithAllowedSignatureAlgorithms(oids ...string) *PathValidationConfig {
	cp := c.clone()
	cp.allowedSignatureAlgorithms = slices.Clone(oids)
	return cp
}

func (c *PathValidationConfig) WithMinimumRSAKeySize(bits int) *PathValidationConfig {
	cp := c.clone()
	if bits < 0 {
		bits = 0
	}
	cp.minimumRSAKeySize = bits
	return cp
}

func (c *PathValidationConfig) WithMinimumECKeySize(bits int) *PathValidationConfig {
	cp := c.clone()
	if bits < 0 {
		bits = 0
	}
	cp.minimumECKeySize = bits
	return cp
}

func (c *PathValidationConfig) WithAdditionalCriticalExtensions(oids ...string) *PathValidationConfig {
	cp := c.clone()
	cp.additionalCriticalExtensions = slices.Clone(oids)
	return cp
}

func (c *PathValidationConfig) WithLegacyV1IntermediatesTrusted(flag bool) *PathValidationConfig {
	cp := c.clone()
	cp.legacyV1IntermediatesTrusted = flag
	return cp
}

func (c *PathValidationConfig) DateTime() time.Time       { return c.dateTime }
func (c *PathValidationConfig) MaxLength() int            { return c.maxLength }
func (c *PathValidationConfig) HasTrustAnchor() bool      { return c.trustAnchor != nil }
func (c *PathValidationConfig) TrustAnchor() *Certificate { return c.trustAnchor }
func (c *PathValidationConfig) PolicySet() []string       { return slices.Clone(c.policySet) }
func (c *PathValidationConfig) AllowedSignatureAlgorithms() []string {
	return slices.Clone(c.allowedSignatureAlgorithms)
}
func (c *PathValidationConfig) MinimumRSAKeySize() int     { return c.minimumRSAKeySize }
func (c *PathValidationConfig) MinimumECKeySize() int      { return c.minimumECKeySize }
func (c *PathValidationConfig) PolicyMappingInhibit() bool { return c.policyMappingInhibit }
func (c *PathValidationConfig) ExplicitPolicy() bool       { return c.explicitPolicy }
func (c *PathValidationConfig) AnyPolicyInhibit() bool     { return c.anyPolicyInhibit }
func (c *PathValidationConfig) AdditionalCriticalExtensions() []string {
	return slices.Clone(c.additionalCriticalExtensions)
}
func (c *PathValidationConfig) LegacyV1IntermediatesTrusted() bool {
	return c.legacyV1IntermediatesTrusted
}

// PathValidationResult holds the RFC 5280 §6.1.6 validation outputs.
//
// PHP equivalent: SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult.
type PathValidationResult struct {
	anchorPolicies        []PolicyInformation
	certificates          []*Certificate
	policies              []PolicyInformation
	publicKeyInfo         *cryptotypes.PublicKeyInfo
	publicKeyAlgorithm    *cryptotypes.AlgorithmIdentifier
	explicitPolicyResults int
}

func (r *PathValidationResult) Certificates() []*Certificate { return slices.Clone(r.certificates) }
func (r *PathValidationResult) Certificate() *Certificate {
	if len(r.certificates) == 0 {
		return nil
	}
	return r.certificates[len(r.certificates)-1]
}
func (r *PathValidationResult) Policies() []PolicyInformation             { return slices.Clone(r.policies) }
func (r *PathValidationResult) PublicKeyInfo() *cryptotypes.PublicKeyInfo { return r.publicKeyInfo }
func (r *PathValidationResult) PublicKeyAlgorithm() *cryptotypes.AlgorithmIdentifier {
	return r.publicKeyAlgorithm
}

// CertificationPath holds certificates ordered from trust anchor (index 0) to
// end-entity certificate (last index).
//
// PHP equivalent: SpomkyLabs\Pki\X509\CertificationPath\CertificationPath.
type CertificationPath struct {
	certs               []*Certificate
	fromPeerSupplied    bool
	anchoredInTrustList bool
}

// NewCertificationPath builds a path from certificates in trust-anchor-to-leaf order.
func NewCertificationPath(certs ...*Certificate) (*CertificationPath, error) {
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: empty certification path", ErrPathBuilding)
	}
	return &CertificationPath{certs: slices.Clone(certs)}, nil
}

// CertificationPathFromCertificateChain converts a peer-supplied CertificateChain
// (leaf-to-root) into a CertificationPath (root-to-leaf) that MUST be validated
// with an explicit trust anchor in [PathValidationConfig].
//
// PHP equivalent: CertificationPath::fromCertificateChain().
func CertificationPathFromCertificateChain(chain *CertificateChain) (*CertificationPath, error) {
	if chain == nil || chain.Len() == 0 {
		return nil, fmt.Errorf("%w: empty certificate chain", ErrPathBuilding)
	}
	src := chain.Certificates()
	rev := make([]*Certificate, len(src))
	for i := range src {
		rev[i] = src[len(src)-1-i]
	}
	return &CertificationPath{certs: rev, fromPeerSupplied: true}, nil
}

// BuildCertificationPathToTarget builds the shortest certification path from
// trustAnchors through optional intermediates to target.
//
// PHP equivalent: CertificationPath::toTarget().
func BuildCertificationPathToTarget(target *Certificate, trustAnchors, intermediates *CertificateBundle) (*CertificationPath, error) {
	paths, err := BuildAllPathsToTarget(target, trustAnchors, intermediates)
	if err != nil {
		return nil, err
	}
	best := paths[0]
	for _, p := range paths[1:] {
		if p.Len() < best.Len() {
			best = p
		}
	}
	return best, nil
}

// BuildAllPathsToTarget finds all certification paths from trustAnchors through
// intermediates to target within upstream builder bounds.
//
// PHP equivalent: CertificationPathBuilder::allPathsToTarget().
func BuildAllPathsToTarget(target *Certificate, trustAnchors, intermediates *CertificateBundle) ([]*CertificationPath, error) {
	if target == nil || trustAnchors == nil || trustAnchors.Len() == 0 {
		return nil, fmt.Errorf("%w: target and trust anchors are required", ErrPathBuilding)
	}
	visitedNodes := 0
	var results []*CertificationPath

	var dfs func(cur *Certificate, chain []*Certificate, seen map[[32]byte]bool) error
	dfs = func(cur *Certificate, chain []*Certificate, seen map[[32]byte]bool) error {
		visitedNodes++
		if visitedNodes > MaxBuilderVisitedNodes {
			return fmt.Errorf("%w: path builder visited more than %d nodes", ErrPathBuilding, MaxBuilderVisitedNodes)
		}
		if len(results) >= MaxBuilderPaths {
			return nil
		}
		// If cur itself is in trustAnchors, we found a complete anchored path!
		if trustAnchors.Contains(cur) {
			rev := make([]*Certificate, len(chain))
			for i := range chain {
				rev[i] = chain[len(chain)-1-i]
			}
			results = append(results, &CertificationPath{certs: rev, anchoredInTrustList: true})
			return nil
		}
		if len(chain) >= MaxBuilderPathLength {
			return nil
		}
		// Search trust anchors first, then intermediates.
		issuers := findIssuers(cur, trustAnchors)
		for _, iss := range issuers {
			h := certHash(iss)
			if seen[h] {
				continue
			}
			rev := make([]*Certificate, len(chain)+1)
			rev[0] = iss
			for i := range chain {
				rev[i+1] = chain[len(chain)-1-i]
			}
			results = append(results, &CertificationPath{certs: rev, anchoredInTrustList: true})
			if len(results) >= MaxBuilderPaths {
				return nil
			}
		}
		if intermediates != nil {
			for _, iss := range findIssuers(cur, intermediates) {
				if trustAnchors.Contains(iss) {
					continue
				}
				self, _ := iss.IsSelfIssued()
				if self && iss.Equals(cur) {
					continue
				}
				h := certHash(iss)
				if seen[h] {
					continue
				}
				nextSeen := make(map[[32]byte]bool, len(seen)+1)
				for k, v := range seen {
					nextSeen[k] = v
				}
				nextSeen[h] = true
				nextChain := append(slices.Clone(chain), iss)
				if err := dfs(iss, nextChain, nextSeen); err != nil {
					return err
				}
			}
		}
		return nil
	}

	startSeen := map[[32]byte]bool{certHash(target): true}
	if err := dfs(target, []*Certificate{target}, startSeen); err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("%w: no certification path found to trust anchor", ErrPathBuilding)
	}
	return results, nil
}

func findIssuers(cert *Certificate, bundle *CertificateBundle) []*Certificate {
	if bundle == nil || bundle.Len() == 0 {
		return nil
	}
	issuerDN := cert.TBSCertificate().Issuer()
	var matches []*Certificate
	// Try AKI -> SKI first, fall back to full bundle DN scan (RFC 4158 §3.5.12).
	if aki, ok := cert.TBSCertificate().Extensions().AuthorityKeyIdentifier(); ok && aki.HasKeyID() {
		for _, cand := range bundle.AllBySubjectKeyID(aki.KeyID()) {
			if eq, err := cand.TBSCertificate().Subject().Equals(issuerDN); err == nil && eq {
				matches = append(matches, cand)
			}
		}
		if len(matches) > 0 {
			return matches
		}
	}
	for _, cand := range bundle.All() {
		if eq, err := cand.TBSCertificate().Subject().Equals(issuerDN); err == nil && eq {
			matches = append(matches, cand)
		}
	}
	return matches
}

func certHash(c *Certificate) [32]byte {
	der, _ := c.ToDER()
	return sha256.Sum256(der)
}

func (p *CertificationPath) Certificates() []*Certificate { return slices.Clone(p.certs) }
func (p *CertificationPath) Len() int                     { return len(p.certs) }
func (p *CertificationPath) EndEntityCertificate() *Certificate {
	if len(p.certs) == 0 {
		return nil
	}
	return p.certs[len(p.certs)-1]
}
func (p *CertificationPath) TrustAnchorCertificate() *Certificate {
	if len(p.certs) == 0 {
		return nil
	}
	return p.certs[0]
}

// Validate runs RFC 5280 §6.1 certification path validation against cfg.
//
// PHP equivalent: CertificationPath::validate() / PathValidator::validate().
func (p *CertificationPath) Validate(cfg *PathValidationConfig, engine cryptotypes.Crypto) (*PathValidationResult, error) {
	if p == nil || len(p.certs) == 0 {
		return nil, fmt.Errorf("%w: no certificates in path", ErrPathValidation)
	}
	if cfg == nil {
		cfg = DefaultPathValidationConfig()
	}
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	var anchor *Certificate
	if cfg.HasTrustAnchor() {
		anchor = cfg.TrustAnchor()
	} else if p.fromPeerSupplied {
		return nil, fmt.Errorf("%w: a peer-supplied certificate chain requires an explicit trust anchor", ErrPathValidation)
	} else {
		anchor = p.certs[0]
	}

	certs := p.certs
	heads := anchor.Equals(certs[0])
	constrain := cfg.anchorConstraints != nil && *cfg.anchorConstraints && (!heads || len(certs) > 1)
	if cfg.anchorConstraints != nil && heads && len(certs) > 1 {
		certs = certs[1:]
	}
	n := len(certs)
	state := &validatorState{
		pathLen:          n,
		tree:             newInitialPolicyTree(),
		explicitPolicy:   n + 1,
		inhibitAnyPolicy: n + 1,
		policyMapping:    n + 1,
		workingIssuer:    anchor.TBSCertificate().Subject(),
		workingPublicKey: anchor.TBSCertificate().SubjectPublicKeyInfo(),
		workingPublicAlg: anchor.TBSCertificate().SubjectPublicKeyInfo().AlgorithmIdentifier(),
		maxPathLength:    cfg.MaxLength(),
	}
	if cfg.ExplicitPolicy() {
		state.explicitPolicy = 0
	}
	if cfg.AnyPolicyInhibit() {
		state.inhibitAnyPolicy = 0
	}
	if cfg.PolicyMappingInhibit() {
		state.policyMapping = 0
	}

	policySet := cfg.PolicySet()
	if constrain {
		tbs := anchor.TBSCertificate()
		exts := tbs.Extensions()
		v := tbs.Validity()
		if tbs.Subject().IsEmpty() || cfg.DateTime().Before(v.NotBefore.Value()) || cfg.DateTime().After(v.NotAfter.Value()) {
			return nil, fmt.Errorf("%w: invalid trust anchor subject or validity", ErrPathValidation)
		}
		if err := checkCriticalExtensions(anchor, cfg.AdditionalCriticalExtensions()); err != nil {
			return nil, err
		}
		if err := state.collectConstraints(exts); err != nil {
			return nil, err
		}
		if bc, ok := exts.BasicConstraints(); ok {
			if !bc.IsCA() {
				return nil, ErrPathValidation
			}
			if bc.HasPathLen() {
				state.maxPathLength = min(state.maxPathLength, bc.PathLen())
			}
		}
		if ku, ok := exts.KeyUsage(); ok && !ku.IsKeyCertSign() {
			return nil, ErrPathValidation
		}
		if pc, ok := exts.PolicyConstraints(); ok {
			if pc.RequireExplicitPolicy() != nil {
				state.explicitPolicy = 0
			}
			if pc.InhibitPolicyMapping() != nil {
				state.policyMapping = 0
			}
		}
		if _, ok := exts.InhibitAnyPolicy(); ok {
			state.inhibitAnyPolicy = 0
		}
		if cp, ok := exts.CertificatePolicies(); ok {
			var selected []string
			anyPolicy := false
			for _, policy := range cp.Policies() {
				if policy.OID == OIDAnyPolicy {
					anyPolicy = true
					break
				}
				if len(policySet) == 0 || slices.Contains(policySet, OIDAnyPolicy) || slices.Contains(policySet, policy.OID) {
					selected = append(selected, policy.OID)
				}
			}
			if !anyPolicy {
				if len(selected) == 0 {
					return nil, ErrPathValidation
				}
				policySet = selected
			}
		}
	}
	ncComparisons := 0
	for i, cert := range certs {
		depth := i + 1
		isFinal := depth == n

		// §6.1.3(a)(1): verify signature algorithm policy, issuer key strength, and signature.
		if err := checkSignaturePolicy(cert.SignatureAlgorithm(), state.workingPublicKey, cfg); err != nil {
			return nil, err
		}
		validSig, err := cert.Verify(state.workingPublicKey, engine)
		if err != nil {
			return nil, fmt.Errorf("%w: failed to verify signature: %v", ErrPathValidation, err)
		}
		if !validSig {
			return nil, fmt.Errorf("%w: certificate signature does not match", ErrPathValidation)
		}

		// §6.1.3(a)(2): validity period.
		val := cert.TBSCertificate().Validity()
		if cfg.DateTime().Before(val.NotBefore.Value()) {
			return nil, fmt.Errorf("%w: certificate validity period has not started", ErrPathValidation)
		}
		if cfg.DateTime().After(val.NotAfter.Value()) {
			return nil, fmt.Errorf("%w: certificate has expired", ErrPathValidation)
		}

		// §6.1.3(a)(4): issuer DN match (fail-closed on StringPrep errors).
		eqIssuer, err := cert.TBSCertificate().Issuer().Equals(state.workingIssuer)
		if err != nil {
			return nil, fmt.Errorf("%w: name preparation failed: %v", ErrPathValidation, err)
		}
		if !eqIssuer {
			return nil, fmt.Errorf("%w: certificate issuer mismatch", ErrPathValidation)
		}

		// §6.1.3(b)(c): name constraints (skip for non-final self-issued certs).
		selfIssued, err := cert.IsSelfIssued()
		if err != nil {
			return nil, fmt.Errorf("%w: name preparation failed: %v", ErrPathValidation, err)
		}
		if !(selfIssued && !isFinal) {
			names, err := collectCertificateNames(cert, cfg)
			if err != nil {
				return nil, err
			}
			if err := countNameConstraintWork(&ncComparisons, state.permittedSubtrees, state.excludedSubtrees, names); err != nil {
				return nil, err
			}
			if err := checkPermittedSubtrees(state.permittedSubtrees, names); err != nil {
				return nil, err
			}
			if err := checkExcludedSubtrees(state.excludedSubtrees, names); err != nil {
				return nil, err
			}
		}

		// §6.1.3(d)(e)(f): certificate policies.
		if cp, ok := cert.TBSCertificate().Extensions().CertificatePolicies(); ok {
			if state.tree != nil {
				kept, err := state.tree.processPolicies(depth, n, state.inhibitAnyPolicy, selfIssued, cp)
				if err != nil {
					return nil, err
				}
				if !kept {
					state.tree = nil
				}
			}
		} else {
			state.tree = nil
		}
		if state.explicitPolicy == 0 && state.tree == nil {
			return nil, fmt.Errorf("%w: no valid policies", ErrPathValidation)
		}

		if !isFinal {
			// §6.1.4 preparation for certificate i+1.
			exts := cert.TBSCertificate().Extensions()
			// (a)(b) policy mappings.
			if pm, ok := exts.PolicyMappings(); ok {
				if pm.HasAnyPolicyMapping() {
					return nil, fmt.Errorf("%w: policyMappings must not contain anyPolicy", ErrPathValidation)
				}
				if state.tree != nil {
					kept, err := state.tree.processMappings(depth, state.policyMapping, cert, pm)
					if err != nil {
						return nil, err
					}
					if !kept {
						state.tree = nil
					}
				}
			}
			// (c) working_issuer_name.
			state.workingIssuer = cert.TBSCertificate().Subject()
			// (d)(e)(f) working public key.
			state.workingPublicKey = cert.TBSCertificate().SubjectPublicKeyInfo()
			state.workingPublicAlg = state.workingPublicKey.AlgorithmIdentifier()
			// (g) name constraints.
			if err := state.collectConstraints(exts); err != nil {
				return nil, err
			}
			// (h) non-self-issued counters.
			if !selfIssued {
				if state.explicitPolicy > 0 {
					state.explicitPolicy--
				}
				if state.policyMapping > 0 {
					state.policyMapping--
				}
				if state.inhibitAnyPolicy > 0 {
					state.inhibitAnyPolicy--
				}
			}
			// (i) policy constraints.
			if pc, ok := exts.PolicyConstraints(); ok {
				if req := pc.RequireExplicitPolicy(); req != nil && *req < state.explicitPolicy {
					state.explicitPolicy = *req
				}
				if inh := pc.InhibitPolicyMapping(); inh != nil && *inh < state.policyMapping {
					state.policyMapping = *inh
				}
			}
			// (j) inhibitAnyPolicy.
			if iap, ok := exts.InhibitAnyPolicy(); ok {
				if iap.SkipCerts() < state.inhibitAnyPolicy {
					state.inhibitAnyPolicy = iap.SkipCerts()
				}
			}
			// (k) basicConstraints.
			if cert.TBSCertificate().Version() == Version3 {
				bc, ok := exts.BasicConstraints()
				if !ok || !bc.IsCA() {
					return nil, fmt.Errorf("%w: intermediate certificate is not a CA", ErrPathValidation)
				}
			} else if !cfg.LegacyV1IntermediatesTrusted() {
				return nil, fmt.Errorf("%w: version %d intermediate CA certificates are not trusted", ErrPathValidation, cert.TBSCertificate().Version()+1)
			}
			// (l) max_path_length.
			if !selfIssued {
				if state.maxPathLength <= 0 {
					return nil, fmt.Errorf("%w: maximum certification path length exceeded", ErrPathValidation)
				}
				state.maxPathLength--
			}
			// (m) pathLenConstraint.
			if bc, ok := exts.BasicConstraints(); ok && bc.HasPathLen() {
				if bc.PathLen() < state.maxPathLength {
					state.maxPathLength = bc.PathLen()
				}
			}
			// (n) keyUsage.
			if ku, ok := exts.KeyUsage(); ok && !ku.IsKeyCertSign() {
				return nil, fmt.Errorf("%w: intermediate CA keyUsage does not assert keyCertSign", ErrPathValidation)
			}
			// (o) critical extensions.
			if err := checkCriticalExtensions(cert, cfg.AdditionalCriticalExtensions()); err != nil {
				return nil, err
			}
		}
	}

	// §6.1.5 wrap-up on leaf certificate.
	leaf := certs[n-1]
	if state.explicitPolicy > 0 {
		state.explicitPolicy--
	}
	if pc, ok := leaf.TBSCertificate().Extensions().PolicyConstraints(); ok {
		if req := pc.RequireExplicitPolicy(); req != nil && *req == 0 {
			state.explicitPolicy = 0
		}
	}
	state.workingPublicKey = leaf.TBSCertificate().SubjectPublicKeyInfo()
	state.workingPublicAlg = state.workingPublicKey.AlgorithmIdentifier()
	if err := checkCriticalExtensions(leaf, cfg.AdditionalCriticalExtensions()); err != nil {
		return nil, err
	}
	if state.tree != nil {
		kept, err := state.tree.calculateIntersection(n, policySet)
		if err != nil {
			return nil, err
		}
		if !kept {
			state.tree = nil
		}
	}
	if state.explicitPolicy == 0 && state.tree == nil {
		return nil, fmt.Errorf("%w: no valid policies after wrap-up", ErrPathValidation)
	}
	return &PathValidationResult{
		certificates: slices.Clone(p.certs),
		policies:     state.tree.policiesAtDepth(n), anchorPolicies: state.tree.anchorDomain(n),
		publicKeyInfo:         state.workingPublicKey,
		publicKeyAlgorithm:    state.workingPublicAlg,
		explicitPolicyResults: state.explicitPolicy,
	}, nil
}

type validatorState struct {
	pathLen           int
	tree              *policyTree
	explicitPolicy    int
	inhibitAnyPolicy  int
	policyMapping     int
	workingIssuer     *x501.Name
	workingPublicKey  *cryptotypes.PublicKeyInfo
	workingPublicAlg  *cryptotypes.AlgorithmIdentifier
	maxPathLength     int
	permittedSubtrees [][]GeneralSubtree
	excludedSubtrees  []GeneralSubtree
}

func checkSignaturePolicy(algo *cryptotypes.AlgorithmIdentifier, issuerPub *cryptotypes.PublicKeyInfo, cfg *PathValidationConfig) error {
	if !slices.Contains(cfg.AllowedSignatureAlgorithms(), algo.OID()) {
		return fmt.Errorf("%w: signature algorithm %s is not allowed", ErrPathValidation, algo.Name())
	}
	if algo.OID() == cryptotypes.OIDRSASSAPSSEncryption {
		params, err := algo.PSSParameters()
		if err != nil || params.Hash == crypto.SHA1 && !slices.Contains(cfg.AllowedSignatureAlgorithms(), cryptotypes.OIDSHA1WithRSAEncryption) {
			return fmt.Errorf("%w: invalid or disallowed RSASSA-PSS parameters", ErrPathValidation)
		}
	}
	switch issuerPub.AlgorithmIdentifier().OID() {
	case cryptotypes.OIDRSAEncryption, cryptotypes.OIDRSASSAPSSEncryption:
		rk, err := issuerPub.RSAPublicKey()
		if err != nil {
			return fmt.Errorf("%w: failed to read issuer RSA public key: %v", ErrPathValidation, err)
		}
		e := rk.PublicExponent()
		// Always reject even or < 3 RSA public exponents (even when floor is 0).
		if e.Sign() <= 0 || e.Int64() < 3 || e.Bit(0) == 0 {
			return fmt.Errorf("%w: issuer RSA public exponent must be an odd integer >= 3", ErrPathValidation)
		}
		if cfg.MinimumRSAKeySize() > 0 && rk.BitLen() < cfg.MinimumRSAKeySize() {
			return fmt.Errorf("%w: issuer RSA key size %d is below minimum %d bits", ErrPathValidation, rk.BitLen(), cfg.MinimumRSAKeySize())
		}
	case cryptotypes.OIDECPublicKey:
		curve, err := issuerPub.AlgorithmIdentifier().NamedCurve()
		if err != nil {
			return fmt.Errorf("%w: failed to read issuer EC curve: %v", ErrPathValidation, err)
		}
		if cfg.MinimumECKeySize() > 0 {
			bits, ok := cryptotypes.CurveOrderBits[curve]
			if !ok {
				return fmt.Errorf("%w: issuer EC curve %s has unknown order size", ErrPathValidation, curve)
			}
			if bits < cfg.MinimumECKeySize() {
				return fmt.Errorf("%w: issuer EC curve order %d is below minimum %d bits", ErrPathValidation, bits, cfg.MinimumECKeySize())
			}
		}
	}
	return nil
}

func checkCriticalExtensions(cert *Certificate, additional []string) error {
	for _, ext := range cert.TBSCertificate().Extensions().All() {
		if !ext.Critical() {
			continue
		}
		if slices.Contains(processedCertExtensions, ext.OID()) || slices.Contains(additional, ext.OID()) {
			continue
		}
		return fmt.Errorf("%w: unrecognized critical extension %s", ErrPathValidation, ext.OID())
	}
	return nil
}

func collectCertificateNames(cert *Certificate, cfg *PathValidationConfig) ([]*GeneralName, error) {
	var names []*GeneralName
	sub := cert.TBSCertificate().Subject()
	if !sub.IsEmpty() {
		if dn, err := NewDirectoryName(sub); err == nil {
			names = append(names, dn)
		}
	}
	if san, ok := cert.TBSCertificate().Extensions().SubjectAlternativeName(); ok {
		names = append(names, san.Names().All()...)
	}
	if cfg.constrainEmail || !cert.TBSCertificate().Extensions().Has(OIDExtSubjectAltName) {
		for _, av := range sub.AllValuesOf("emailAddress") {
			rn, err := NewRFC822Name(av.String())
			if err != nil {
				return nil, fmt.Errorf("%w: invalid subject email", ErrPathValidation)
			}
			names = append(names, rn)
		}
	}
	if cfg.constrainCN {
		for _, v := range sub.AllValuesOf("cn") {
			if host := commonHost(v.String()); host != "" {
				gn, err := NewDNSName(host)
				if err != nil {
					return nil, ErrPathValidation
				}
				names = append(names, gn)
			}
		}
	}
	return names, nil
}

func countNameConstraintWork(total *int, permitted [][]GeneralSubtree, excluded []GeneralSubtree, names []*GeneralName) error {
	costs := make(map[int]int)
	addSubtrees := func(list []GeneralSubtree) {
		for _, st := range list {
			cost := 1
			if st.Base.Tag() == TagDirectoryName && st.Base.DirectoryName() != nil {
				if l := st.Base.DirectoryName().Len(); l > 1 {
					cost = l
				}
			}
			costs[st.Base.Tag()] += cost
		}
	}
	for _, set := range permitted {
		addSubtrees(set)
	}
	addSubtrees(excluded)
	if len(costs) == 0 {
		return nil
	}
	for _, name := range names {
		*total += costs[name.Tag()]
		if *total > MaxNameConstraintComparisons {
			return fmt.Errorf("%w: name constraint checks exceeded %d comparisons", ErrPathValidation, MaxNameConstraintComparisons)
		}
	}
	return nil
}

func checkPermittedSubtrees(permitted [][]GeneralSubtree, names []*GeneralName) error {
	if len(permitted) == 0 {
		return nil
	}
	for _, name := range names {
		for _, set := range permitted {
			hasTag := false
			matched := false
			for _, st := range set {
				if st.Base.Tag() != name.Tag() {
					continue
				}
				hasTag = true
				ok, err := matchesSubtree(st, name)
				if err != nil {
					return err
				}
				if ok {
					matched = true
					break
				}
			}
			if hasTag && !matched {
				return fmt.Errorf("%w: name %q is not within permitted subtrees", ErrPathValidation, name.String())
			}
		}
	}
	return nil
}

func checkExcludedSubtrees(excluded []GeneralSubtree, names []*GeneralName) error {
	if len(excluded) == 0 {
		return nil
	}
	for _, name := range names {
		for _, st := range excluded {
			if st.Base.Tag() != name.Tag() {
				continue
			}
			ok, err := intersectsSubtree(st, name)
			if err != nil {
				return err
			}
			if ok {
				return fmt.Errorf("%w: name %q falls within an excluded subtree", ErrPathValidation, name.String())
			}
		}
	}
	return nil
}

// WithTrustAnchorConstraintsEnforced selects whether to process anchor constraints.
// By default the anchor is processed only when included in the path.
func (c *PathValidationConfig) WithTrustAnchorConstraintsEnforced(v bool) *PathValidationConfig {
	n := c.clone()
	n.anchorConstraints = &v
	return n
}

// WithSubjectEmailAddressesConstrained includes subject email attributes even with a SAN. Off by default.
func (c *PathValidationConfig) WithSubjectEmailAddressesConstrained(v bool) *PathValidationConfig {
	n := c.clone()
	n.constrainEmail = v
	return n
}

// WithCommonNameHostsConstrained includes host-like common names in DNS constraints. Off by default.
func (c *PathValidationConfig) WithCommonNameHostsConstrained(v bool) *PathValidationConfig {
	n := c.clone()
	n.constrainCN = v
	return n
}

// UserConstrainedPolicies returns valid policies in the trust anchor domain.
func (r *PathValidationResult) UserConstrainedPolicies() []PolicyInformation {
	return slices.Clone(r.anchorPolicies)
}

func (state *validatorState) collectConstraints(exts *Extensions) error {
	if nc, ok := exts.NameConstraints(); ok {
		perm := nc.Permitted()
		excl := nc.Excluded()
		if len(perm) == 0 && len(excl) == 0 {
			return fmt.Errorf("%w: nameConstraints extension must not be empty", ErrPathValidation)
		}
		for _, st := range perm {
			if err := assertSubtreeSupported(st); err != nil {
				return err
			}
		}
		for _, st := range excl {
			if err := assertSubtreeSupported(st); err != nil {
				return err
			}
		}
		if len(perm) > 0 {
			state.permittedSubtrees = append(state.permittedSubtrees, perm)
		}
		if len(excl) > 0 {
			state.excludedSubtrees = append(state.excludedSubtrees, excl...)
		}
	}
	return nil
}
