// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package x509

import (
	"cmp"
	"crypto"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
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

func (c *PathValidationConfig) DateTime() time.Time {
	if c.dateTime.IsZero() {
		return time.Now().UTC()
	}
	return c.dateTime
}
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
	anchors := indexIssuers(trustAnchors)
	candidates := indexIssuers(intermediates)
	start, err := indexCert(target)
	if err != nil {
		return nil, err
	}
	visitedNodes := 0
	seen := map[[32]byte]bool{}
	var results []*CertificationPath
	var dfs func(*indexedCert, []*Certificate) error
	dfs = func(cur *indexedCert, chain []*Certificate) error {
		visitedNodes++
		if visitedNodes > MaxBuilderVisitedNodes {
			return fmt.Errorf("%w: node limit", ErrPathBuilding)
		}
		for _, issuer := range anchors.find(cur) {
			if len(results) >= MaxBuilderPaths {
				return fmt.Errorf("%w: path limit", ErrPathBuilding)
			}
			rev := slices.Clone(chain)
			if issuer.hash != cur.hash {
				rev = append(rev, issuer.cert)
			}
			slices.Reverse(rev)
			results = append(results, &CertificationPath{certs: rev, anchoredInTrustList: true})
		}
		if len(chain) >= MaxBuilderPathLength {
			return nil
		}
		seen[cur.hash] = true
		defer delete(seen, cur.hash)
		for _, issuer := range candidates.find(cur) {
			if issuer.subject == issuer.issuer || seen[issuer.hash] {
				continue
			}
			if err := dfs(issuer, append(chain, issuer.cert)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := dfs(start, []*Certificate{target}); err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("%w: no certification path found to trust anchor", ErrPathBuilding)
	}
	return results, nil
}

// Preserve RDN order and frame each value so binary attributes remain distinct.
func nameKey(n *x501.Name) (string, error) {
	var key strings.Builder
	for _, rdn := range n.All() {
		var attrs []string
		for _, a := range rdn.All() {
			k, err := a.ComparisonKey()
			if err != nil {
				return "", fmt.Errorf("%w: %v", ErrPathBuilding, err)
			}
			attrs = append(attrs, k)
		}
		slices.Sort(attrs)
		fmt.Fprintf(&key, "%d:", len(attrs))
		for _, attr := range attrs {
			fmt.Fprintf(&key, "%d:%s", len(attr), attr)
		}
	}
	return key.String(), nil
}

type indexedCert struct {
	cert            *Certificate
	subject, issuer string
	hash            [32]byte
}

func indexCert(c *Certificate) (*indexedCert, error) {
	if c == nil {
		return nil, ErrPathBuilding
	}
	t := c.TBSCertificate()
	subject, err := nameKey(t.Subject())
	if err != nil {
		return nil, err
	}
	issuer, err := nameKey(t.Issuer())
	if err != nil {
		return nil, err
	}
	der, err := c.ToDER()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPathBuilding, err)
	}
	return &indexedCert{c, subject, issuer, sha256.Sum256(der)}, nil
}

type nameIndex map[string][]*indexedCert
type issuerIndex struct {
	names nameIndex
	keys  map[string]nameIndex
}

func indexIssuers(b *CertificateBundle) issuerIndex {
	index := issuerIndex{nameIndex{}, map[string]nameIndex{}}
	if b == nil {
		return index
	}
	add := func(id string, e *indexedCert) {
		if index.keys[id] == nil {
			index.keys[id] = nameIndex{}
		}
		index.keys[id][e.subject] = append(index.keys[id][e.subject], e)
	}
	var declared []struct {
		id string
		e  *indexedCert
	}
	for _, cert := range b.All() {
		e, err := indexCert(cert)
		if err != nil {
			continue
		}
		index.names[e.subject] = append(index.names[e.subject], e)
		t := cert.TBSCertificate()
		kid := string(t.SubjectPublicKeyInfo().KeyIdentifier())
		add(kid, e)
		if ski, ok := t.Extensions().SubjectKeyIdentifier(); ok && string(ski.KeyID()) != kid {
			declared = append(declared, struct {
				id string
				e  *indexedCert
			}{string(ski.KeyID()), e})
		}
	}
	for _, item := range declared {
		add(item.id, item.e)
	}
	return index
}
func (index issuerIndex) find(cur *indexedCert) []*indexedCert {
	if aki, ok := cur.cert.TBSCertificate().Extensions().AuthorityKeyIdentifier(); ok && aki.HasKeyID() {
		if matches, ok := index.keys[string(aki.KeyID())]; ok {
			return matches[cur.issuer]
		}
	}
	return index.names[cur.issuer]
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

const maxSignatureChecks = 256

type validationBudget struct {
	signatures, comparisons int
	policy                  policyWork
}

// ValidatePathsToTarget tries candidate paths shortest first with one evaluation
// time and work budget. If all fail it returns the first validation error.
func ValidatePathsToTarget(target *Certificate, anchors, intermediates *CertificateBundle, cfg *PathValidationConfig, engine cryptotypes.Crypto) (*PathValidationResult, error) {
	paths, err := BuildAllPathsToTarget(target, anchors, intermediates)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(paths, func(a, b *CertificationPath) int { return cmp.Compare(a.Len(), b.Len()) })
	if cfg == nil {
		cfg = DefaultPathValidationConfig()
	}
	cfg = cfg.WithDateTime(cfg.DateTime())
	var budget validationBudget
	var first error
	for _, path := range paths {
		result, err := path.validate(cfg, engine, &budget)
		if err == nil {
			return result, nil
		}
		if first == nil {
			first = err
		}
		if budget.signatures >= maxSignatureChecks || budget.comparisons > MaxNameConstraintComparisons || budget.policy.steps > MaxPolicySteps || budget.policy.nodes >= MaxPolicyNodes {
			break
		}
	}
	return nil, first
}

// Validate runs RFC 5280 §6.1 certification path validation against cfg.
//
// PHP equivalent: CertificationPath::validate() / PathValidator::validate().
func (p *CertificationPath) Validate(cfg *PathValidationConfig, engine cryptotypes.Crypto) (*PathValidationResult, error) {
	return p.validate(cfg, engine, &validationBudget{})
}
func (p *CertificationPath) validate(cfg *PathValidationConfig, engine cryptotypes.Crypto, budget *validationBudget) (*PathValidationResult, error) {
	if p == nil || len(p.certs) == 0 {
		return nil, fmt.Errorf("%w: no certificates in path", ErrPathValidation)
	}
	if cfg == nil {
		cfg = DefaultPathValidationConfig()
	}
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	evaluationTime := cfg.DateTime()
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
		tree:             initialPolicyTree(&budget.policy),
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
		if tbs.Subject().IsEmpty() || evaluationTime.Before(v.NotBefore.Value()) || evaluationTime.After(v.NotAfter.Value()) {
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

	for i, cert := range certs {
		depth := i + 1
		isFinal := depth == n

		// §6.1.3(a)(1): verify signature algorithm policy, issuer key strength, and signature.
		if err := checkSignaturePolicy(cert.SignatureAlgorithm(), state.workingPublicKey, cfg); err != nil {
			return nil, err
		}
		budget.signatures++
		if budget.signatures > maxSignatureChecks {
			return nil, fmt.Errorf("%w: signature check limit exceeded", ErrPathValidation)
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
		if evaluationTime.Before(val.NotBefore.Value()) {
			return nil, fmt.Errorf("%w: certificate validity period has not started", ErrPathValidation)
		}
		if evaluationTime.After(val.NotAfter.Value()) {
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
			if err := countNameConstraintWork(&budget.comparisons, state.permittedSubtrees, state.excludedSubtrees, names); err != nil {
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
		dn, err := NewDirectoryName(sub)
		if err != nil {
			return nil, ErrPathValidation
		}
		names = append(names, dn)
	}
	if san, ok := cert.TBSCertificate().Extensions().SubjectAlternativeName(); ok {
		names = append(names, san.Names().All()...)
	}
	if cfg.constrainEmail || !cert.TBSCertificate().Extensions().Has(OIDExtSubjectAltName) {
		for _, av := range sub.AllValuesOf("emailAddress") {
			text, err := av.IdentityText()
			if err != nil {
				return nil, ErrPathValidation
			}
			rn, err := NewRFC822Name(text)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid subject email", ErrPathValidation)
			}
			names = append(names, rn)
		}
	}
	if cfg.constrainCN {
		for _, v := range sub.AllValuesOf("cn") {
			text, err := v.IdentityText()
			if err != nil {
				return nil, ErrPathValidation
			}
			if host := commonHost(text); host != "" {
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
	costs := map[int]int{}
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
	for _, name := range names {
		*total += costs[name.Tag()]
		if *total > MaxNameConstraintComparisons {
			return fmt.Errorf("%w: name constraint checks exceeded %d comparisons", ErrPathValidation, MaxNameConstraintComparisons)
		}
	}
	return nil
}

func byTag(set []GeneralSubtree) map[int][]GeneralSubtree {
	groups := make(map[int][]GeneralSubtree)
	for _, st := range set {
		tag := st.Base.Tag()
		groups[tag] = append(groups[tag], st)
	}
	return groups
}
func checkPermittedSubtrees(permitted [][]GeneralSubtree, names []*GeneralName) error {
	if len(permitted) == 0 {
		return nil
	}
	for _, set := range permitted {
		groups := byTag(set)
		for _, name := range names {
			applicable := groups[name.Tag()]
			matched := false
			for _, st := range applicable {
				ok, err := matchesSubtree(st, name)
				if err != nil {
					return err
				}
				if ok {
					matched = true
					break
				}
			}
			if len(applicable) > 0 && !matched {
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
	groups := byTag(excluded)
	for _, name := range names {
		for _, st := range groups[name.Tag()] {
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
