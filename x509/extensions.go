// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package x509

import (
	"bytes"
	"fmt"
	"math/big"
	"slices"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/x501"
)

// RFC 5280 and RFC 5755 extension OIDs.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Extension\Extension::OID_*.
const (
	OIDExtSubjectDirectoryAttributes = "2.5.29.9"
	OIDExtSubjectKeyIdentifier       = "2.5.29.14"
	OIDExtKeyUsage                   = "2.5.29.15"
	OIDExtPrivateKeyUsagePeriod      = "2.5.29.16"
	OIDExtSubjectAltName             = "2.5.29.17"
	OIDExtIssuerAltName              = "2.5.29.18"
	OIDExtBasicConstraints           = "2.5.29.19"
	OIDExtNameConstraints            = "2.5.29.30"
	OIDExtCRLDistributionPoints      = "2.5.29.31"
	OIDExtCertificatePolicies        = "2.5.29.32"
	OIDExtPolicyMappings             = "2.5.29.33"
	OIDExtAuthorityKeyIdentifier     = "2.5.29.35"
	OIDExtPolicyConstraints          = "2.5.29.36"
	OIDExtExtendedKeyUsage           = "2.5.29.37"
	OIDExtFreshestCRL                = "2.5.29.46"
	OIDExtInhibitAnyPolicy           = "2.5.29.54"
	OIDExtTargetInformation          = "2.5.29.55"
	OIDExtNoRevocationAvailable      = "2.5.29.56"
	OIDExtAuthorityInfoAccess        = "1.3.6.1.5.5.7.1.1"
	OIDExtAAControls                 = "1.3.6.1.5.5.7.1.6"
	OIDExtSubjectInfoAccess          = "1.3.6.1.5.5.7.1.11"

	// Certificate policy special OID and qualifier OIDs.
	OIDAnyPolicy       = "2.5.29.32.0"
	OIDQualifierCPS    = "1.3.6.1.5.5.7.2.1"
	OIDQualifierNotice = "1.3.6.1.5.5.7.2.2"

	// AIA / SIA access method OIDs.
	OIDAccessMethodOCSP         = "1.3.6.1.5.5.7.48.1"
	OIDAccessMethodCAIssuers    = "1.3.6.1.5.5.7.48.2"
	OIDAccessMethodTimeStamping = "1.3.6.1.5.5.7.48.3"
	OIDAccessMethodCARepository = "1.3.6.1.5.5.7.48.5"

	// Extended Key Usage purpose OIDs (RFC 5280 §4.2.1.12).
	OIDEKUServerAuth      = "1.3.6.1.5.5.7.3.1"
	OIDEKUClientAuth      = "1.3.6.1.5.5.7.3.2"
	OIDEKUCodeSigning     = "1.3.6.1.5.5.7.3.3"
	OIDEKUEmailProtection = "1.3.6.1.5.5.7.3.4"
	OIDEKUTimeStamping    = "1.3.6.1.5.5.7.3.8"
	OIDEKUOCSPSigning     = "1.3.6.1.5.5.7.3.9"
)

// Extension is implemented by every X.509 v3 certificate and AC extension.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Extension\Extension.
type Extension interface {
	OID() string
	Critical() bool
	ValueDER() ([]byte, error)
	ToASN1() (*asn1.Sequence, error)
}

func extensionToASN1(ext Extension) (*asn1.Sequence, error) {
	oidEl, err := asn1.NewObjectIdentifier(ext.OID())
	if err != nil {
		return nil, err
	}
	val, err := ext.ValueDER()
	if err != nil {
		return nil, err
	}
	elems := []asn1.Element{oidEl}
	if ext.Critical() {
		elems = append(elems, asn1.NewBoolean(true))
	}
	elems = append(elems, asn1.NewOctetString(val))
	return asn1.NewSequence(elems...), nil
}

// ExtensionFromASN1 decodes a single X.509 Extension SEQUENCE.
//
// PHP equivalent: Extension::fromASN1().
func ExtensionFromASN1(seq *asn1.Sequence) (Extension, error) {
	if seq == nil || (seq.Len() != 2 && seq.Len() != 3) {
		return nil, fmt.Errorf("%w: Extension must have 2 or 3 elements", ErrInvalidExtension)
	}
	el0, _ := seq.At(0)
	oidEl, err := el0.AsObjectIdentifier()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
	}
	oid := oidEl.OID()
	critical := false
	valIdx := 1
	if seq.Len() == 3 {
		el1, _ := seq.At(1)
		b, err := el1.AsBoolean()
		if err != nil {
			return nil, fmt.Errorf("%w: extension critical flag must be BOOLEAN", ErrInvalidExtension)
		}
		critical = b.Value()
		valIdx = 2
	}
	valEl, _ := seq.At(valIdx)
	octets, err := valEl.AsOctetString()
	if err != nil {
		return nil, fmt.Errorf("%w: extension extnValue must be OCTET STRING", ErrInvalidExtension)
	}
	return decodeExtensionValue(oid, critical, octets.Bytes())
}

func decodeExtensionValue(oid string, critical bool, der []byte) (Extension, error) {
	switch oid {
	case OIDExtBasicConstraints:
		return decodeBasicConstraints(critical, der)
	case OIDExtKeyUsage:
		return decodeKeyUsage(critical, der)
	case OIDExtExtendedKeyUsage:
		return decodeExtendedKeyUsage(critical, der)
	case OIDExtSubjectKeyIdentifier:
		return decodeSubjectKeyIdentifier(critical, der)
	case OIDExtAuthorityKeyIdentifier:
		return decodeAuthorityKeyIdentifier(critical, der)
	case OIDExtSubjectAltName:
		return decodeSAN(OIDExtSubjectAltName, critical, der)
	case OIDExtIssuerAltName:
		return decodeSAN(OIDExtIssuerAltName, critical, der)
	case OIDExtNameConstraints:
		return decodeNameConstraints(critical, der)
	case OIDExtCertificatePolicies:
		return decodeCertificatePolicies(critical, der)
	case OIDExtPolicyMappings:
		return decodePolicyMappings(critical, der)
	case OIDExtPolicyConstraints:
		return decodePolicyConstraints(critical, der)
	case OIDExtInhibitAnyPolicy:
		return decodeInhibitAnyPolicy(critical, der)
	case OIDExtCRLDistributionPoints:
		return decodeCRLDistributionPoints(OIDExtCRLDistributionPoints, critical, der)
	case OIDExtFreshestCRL:
		return decodeCRLDistributionPoints(OIDExtFreshestCRL, critical, der)
	case OIDExtAuthorityInfoAccess:
		return decodeInfoAccess(OIDExtAuthorityInfoAccess, critical, der)
	case OIDExtSubjectInfoAccess:
		return decodeInfoAccess(OIDExtSubjectInfoAccess, critical, der)
	case OIDExtSubjectDirectoryAttributes:
		return decodeSubjectDirectoryAttributes(critical, der)
	case OIDExtNoRevocationAvailable:
		return decodeNoRevocationAvailable(critical, der)
	case OIDExtTargetInformation:
		return decodeTargetInformation(critical, der)
	case OIDExtAAControls:
		return decodeAAControls(critical, der)
	default:
		return NewUnknownExtension(oid, critical, der), nil
	}
}

// Extensions holds an ordered, duplicate-free collection of X.509 extensions.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Extensions.
type Extensions struct {
	list  []Extension
	byOID map[string]Extension
}

// NewExtensions builds an Extensions collection (last-write-wins if duplicate OIDs
// are passed programmatically, matching PHP's Extensions::create).
func NewExtensions(exts ...Extension) *Extensions {
	e := &Extensions{byOID: make(map[string]Extension, len(exts))}
	for _, ext := range exts {
		if ext == nil {
			continue
		}
		if _, exists := e.byOID[ext.OID()]; exists {
			for i, cur := range e.list {
				if cur.OID() == ext.OID() {
					e.list[i] = ext
					break
				}
			}
		} else {
			e.list = append(e.list, ext)
		}
		e.byOID[ext.OID()] = ext
	}
	return e
}

// ExtensionsFromASN1 decodes an Extensions SEQUENCE OF Extension, rejecting
// duplicate OIDs per RFC 5280 §4.2.
func ExtensionsFromASN1(seq *asn1.Sequence) (*Extensions, error) {
	if seq == nil {
		return NewExtensions(), nil
	}
	e := &Extensions{
		list:  make([]Extension, 0, seq.Len()),
		byOID: make(map[string]Extension, seq.Len()),
	}
	for _, el := range seq.Elements() {
		extSeq, err := el.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		ext, err := ExtensionFromASN1(extSeq)
		if err != nil {
			return nil, err
		}
		if _, dup := e.byOID[ext.OID()]; dup {
			return nil, fmt.Errorf("%w: duplicate extension OID %s", ErrInvalidExtension, ext.OID())
		}
		e.list = append(e.list, ext)
		e.byOID[ext.OID()] = ext
	}
	return e, nil
}

// All returns all extensions in order.
func (e *Extensions) All() []Extension {
	if e == nil {
		return nil
	}
	return slices.Clone(e.list)
}

// Len returns the number of extensions.
func (e *Extensions) Len() int {
	if e == nil {
		return 0
	}
	return len(e.list)
}

// Has reports whether an extension with oid is present.
func (e *Extensions) Has(oid string) bool {
	if e == nil {
		return false
	}
	_, ok := e.byOID[oid]
	return ok
}

// Get returns the extension with oid, if present.
func (e *Extensions) Get(oid string) (Extension, bool) {
	if e == nil {
		return nil, false
	}
	ext, ok := e.byOID[oid]
	return ext, ok
}

// WithExtensions returns a copy with exts added or replaced by OID.
func (e *Extensions) WithExtensions(exts ...Extension) *Extensions {
	combined := make([]Extension, 0, e.Len()+len(exts))
	if e != nil {
		combined = append(combined, e.list...)
	}
	combined = append(combined, exts...)
	return NewExtensions(combined...)
}

// ToASN1 encodes e as SEQUENCE OF Extension.
func (e *Extensions) ToASN1() (*asn1.Sequence, error) {
	elems := make([]asn1.Element, 0, e.Len())
	for _, ext := range e.list {
		seq, err := ext.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, seq)
	}
	return asn1.NewSequence(elems...), nil
}

// Typed extension accessors.
func (e *Extensions) BasicConstraints() (*BasicConstraintsExtension, bool) {
	ext, ok := e.Get(OIDExtBasicConstraints)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*BasicConstraintsExtension)
	return v, ok
}

func (e *Extensions) KeyUsage() (*KeyUsageExtension, bool) {
	ext, ok := e.Get(OIDExtKeyUsage)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*KeyUsageExtension)
	return v, ok
}

func (e *Extensions) ExtendedKeyUsage() (*ExtendedKeyUsageExtension, bool) {
	ext, ok := e.Get(OIDExtExtendedKeyUsage)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*ExtendedKeyUsageExtension)
	return v, ok
}

func (e *Extensions) SubjectKeyIdentifier() (*SubjectKeyIdentifierExtension, bool) {
	ext, ok := e.Get(OIDExtSubjectKeyIdentifier)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*SubjectKeyIdentifierExtension)
	return v, ok
}

func (e *Extensions) AuthorityKeyIdentifier() (*AuthorityKeyIdentifierExtension, bool) {
	ext, ok := e.Get(OIDExtAuthorityKeyIdentifier)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*AuthorityKeyIdentifierExtension)
	return v, ok
}

func (e *Extensions) SubjectAlternativeName() (*AlternativeNameExtension, bool) {
	ext, ok := e.Get(OIDExtSubjectAltName)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*AlternativeNameExtension)
	return v, ok
}

func (e *Extensions) IssuerAlternativeName() (*AlternativeNameExtension, bool) {
	ext, ok := e.Get(OIDExtIssuerAltName)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*AlternativeNameExtension)
	return v, ok
}

func (e *Extensions) NameConstraints() (*NameConstraintsExtension, bool) {
	ext, ok := e.Get(OIDExtNameConstraints)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*NameConstraintsExtension)
	return v, ok
}

func (e *Extensions) CertificatePolicies() (*CertificatePoliciesExtension, bool) {
	ext, ok := e.Get(OIDExtCertificatePolicies)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*CertificatePoliciesExtension)
	return v, ok
}

func (e *Extensions) PolicyMappings() (*PolicyMappingsExtension, bool) {
	ext, ok := e.Get(OIDExtPolicyMappings)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*PolicyMappingsExtension)
	return v, ok
}

func (e *Extensions) PolicyConstraints() (*PolicyConstraintsExtension, bool) {
	ext, ok := e.Get(OIDExtPolicyConstraints)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*PolicyConstraintsExtension)
	return v, ok
}

func (e *Extensions) InhibitAnyPolicy() (*InhibitAnyPolicyExtension, bool) {
	ext, ok := e.Get(OIDExtInhibitAnyPolicy)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*InhibitAnyPolicyExtension)
	return v, ok
}

func (e *Extensions) TargetInformation() (*TargetInformationExtension, bool) {
	ext, ok := e.Get(OIDExtTargetInformation)
	if !ok {
		return nil, false
	}
	v, ok := ext.(*TargetInformationExtension)
	return v, ok
}

// --- 1. UnknownExtension ---

// UnknownExtension preserves the raw extnValue octets of any unrecognized extension OID.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension.
type UnknownExtension struct {
	oid      string
	critical bool
	raw      []byte
}

// NewUnknownExtension creates an UnknownExtension.
func NewUnknownExtension(oid string, critical bool, raw []byte) *UnknownExtension {
	return &UnknownExtension{oid: oid, critical: critical, raw: bytes.Clone(raw)}
}

func (u *UnknownExtension) OID() string                     { return u.oid }
func (u *UnknownExtension) Critical() bool                  { return u.critical }
func (u *UnknownExtension) ValueDER() ([]byte, error)       { return bytes.Clone(u.raw), nil }
func (u *UnknownExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(u) }

// --- 2. BasicConstraintsExtension ---

// BasicConstraintsExtension implements RFC 5280 §4.2.1.9 Basic Constraints.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension.
type BasicConstraintsExtension struct {
	critical bool
	ca       bool
	pathLen  *int
}

// NewBasicConstraints creates a BasicConstraintsExtension.
func NewBasicConstraints(critical, ca bool, pathLen *int) *BasicConstraintsExtension {
	var pl *int
	if pathLen != nil {
		v := *pathLen
		pl = &v
	}
	return &BasicConstraintsExtension{critical: critical, ca: ca, pathLen: pl}
}

func (b *BasicConstraintsExtension) OID() string      { return OIDExtBasicConstraints }
func (b *BasicConstraintsExtension) Critical() bool   { return b.critical }
func (b *BasicConstraintsExtension) IsCA() bool       { return b.ca }
func (b *BasicConstraintsExtension) HasPathLen() bool { return b.pathLen != nil }
func (b *BasicConstraintsExtension) PathLen() int {
	if b.pathLen == nil {
		return 0
	}
	return *b.pathLen
}

func (b *BasicConstraintsExtension) ValueDER() ([]byte, error) {
	var elems []asn1.Element
	if b.ca {
		elems = append(elems, asn1.NewBoolean(true))
	}
	if b.pathLen != nil {
		elems = append(elems, asn1.NewInteger(int64(*b.pathLen)))
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (b *BasicConstraintsExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(b) }

func decodeBasicConstraints(critical bool, der []byte) (*BasicConstraintsExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: basicConstraints: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: basicConstraints: %v", ErrInvalidExtension, err)
	}
	ca := false
	var pathLen *int
	idx := 0
	if seq.Has(idx, asn1.TagBoolean) {
		el, _ := seq.At(idx)
		bv, err := el.AsBoolean()
		if err != nil {
			return nil, fmt.Errorf("%w: basicConstraints: %v", ErrInvalidExtension, err)
		}
		ca = bv.Value()
		idx++
	}
	if seq.Has(idx, asn1.TagInteger) {
		el, _ := seq.At(idx)
		iv, err := el.AsInteger()
		if err != nil {
			return nil, fmt.Errorf("%w: basicConstraints: %v", ErrInvalidExtension, err)
		}
		n, err := iv.Int()
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%w: basicConstraints pathLenConstraint must be non-negative", ErrInvalidExtension)
		}
		pathLen = &n
		idx++
	}
	if idx != seq.Len() {
		return nil, fmt.Errorf("%w: basicConstraints has unexpected trailing elements", ErrInvalidExtension)
	}
	return &BasicConstraintsExtension{critical: critical, ca: ca, pathLen: pathLen}, nil
}

// --- 3. KeyUsageExtension ---

// KeyUsage bit flags matching PHP KeyUsageExtension constants (9-bit MSB-first mask).
const (
	KeyUsageDigitalSignature uint16 = 0x100
	KeyUsageNonRepudiation   uint16 = 0x080
	KeyUsageKeyEncipherment  uint16 = 0x040
	KeyUsageDataEncipherment uint16 = 0x020
	KeyUsageKeyAgreement     uint16 = 0x010
	KeyUsageKeyCertSign      uint16 = 0x008
	KeyUsageCRLSign          uint16 = 0x004
	KeyUsageEncipherOnly     uint16 = 0x002
	KeyUsageDecipherOnly     uint16 = 0x001
)

// KeyUsageExtension implements RFC 5280 §4.2.1.3 Key Usage.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension.
type KeyUsageExtension struct {
	critical bool
	flags    uint16
}

// NewKeyUsage creates a KeyUsageExtension from a bitmask of KeyUsage* flags.
func NewKeyUsage(critical bool, flags uint16) *KeyUsageExtension {
	return &KeyUsageExtension{critical: critical, flags: flags & 0x1FF}
}

func (k *KeyUsageExtension) OID() string              { return OIDExtKeyUsage }
func (k *KeyUsageExtension) Critical() bool           { return k.critical }
func (k *KeyUsageExtension) Flags() uint16            { return k.flags }
func (k *KeyUsageExtension) IsDigitalSignature() bool { return k.flags&KeyUsageDigitalSignature != 0 }
func (k *KeyUsageExtension) IsNonRepudiation() bool   { return k.flags&KeyUsageNonRepudiation != 0 }
func (k *KeyUsageExtension) IsKeyEncipherment() bool  { return k.flags&KeyUsageKeyEncipherment != 0 }
func (k *KeyUsageExtension) IsDataEncipherment() bool { return k.flags&KeyUsageDataEncipherment != 0 }
func (k *KeyUsageExtension) IsKeyAgreement() bool     { return k.flags&KeyUsageKeyAgreement != 0 }
func (k *KeyUsageExtension) IsKeyCertSign() bool      { return k.flags&KeyUsageKeyCertSign != 0 }
func (k *KeyUsageExtension) IsCRLSign() bool          { return k.flags&KeyUsageCRLSign != 0 }
func (k *KeyUsageExtension) IsEncipherOnly() bool     { return k.flags&KeyUsageEncipherOnly != 0 }
func (k *KeyUsageExtension) IsDecipherOnly() bool     { return k.flags&KeyUsageDecipherOnly != 0 }

func (k *KeyUsageExtension) ValueDER() ([]byte, error) {
	bs := asn1.NewFlags(uint64(k.flags), 9).BitString().WithoutTrailingZeroes()
	return bs.ToDER()
}

func (k *KeyUsageExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(k) }

func decodeKeyUsage(critical bool, der []byte) (*KeyUsageExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: keyUsage: %v", ErrInvalidExtension, err)
	}
	bs, err := u.AsBitString()
	if err != nil {
		return nil, fmt.Errorf("%w: keyUsage: %v", ErrInvalidExtension, err)
	}
	f := asn1.FlagsFromBitString(bs, 9)
	return &KeyUsageExtension{critical: critical, flags: uint16(f.Mask())}, nil
}

// --- 4. ExtendedKeyUsageExtension ---

// ExtendedKeyUsageExtension implements RFC 5280 §4.2.1.12 Extended Key Usage.
type ExtendedKeyUsageExtension struct {
	critical bool
	purposes []string
}

// NewExtendedKeyUsage creates an ExtendedKeyUsageExtension.
func NewExtendedKeyUsage(critical bool, purposes ...string) (*ExtendedKeyUsageExtension, error) {
	for _, p := range purposes {
		if _, err := asn1.NewObjectIdentifier(p); err != nil {
			return nil, fmt.Errorf("%w: invalid EKU OID %q", ErrInvalidExtension, p)
		}
	}
	return &ExtendedKeyUsageExtension{critical: critical, purposes: slices.Clone(purposes)}, nil
}

func (e *ExtendedKeyUsageExtension) OID() string         { return OIDExtExtendedKeyUsage }
func (e *ExtendedKeyUsageExtension) Critical() bool      { return e.critical }
func (e *ExtendedKeyUsageExtension) Purposes() []string  { return slices.Clone(e.purposes) }
func (e *ExtendedKeyUsageExtension) Has(oid string) bool { return slices.Contains(e.purposes, oid) }

func (e *ExtendedKeyUsageExtension) ValueDER() ([]byte, error) {
	elems := make([]asn1.Element, len(e.purposes))
	for i, p := range e.purposes {
		oidEl, err := asn1.NewObjectIdentifier(p)
		if err != nil {
			return nil, err
		}
		elems[i] = oidEl
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (e *ExtendedKeyUsageExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(e) }

func decodeExtendedKeyUsage(critical bool, der []byte) (*ExtendedKeyUsageExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: extendedKeyUsage: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: extendedKeyUsage: %v", ErrInvalidExtension, err)
	}
	purposes := make([]string, 0, seq.Len())
	for _, el := range seq.Elements() {
		oid, err := el.AsObjectIdentifier()
		if err != nil {
			return nil, fmt.Errorf("%w: extendedKeyUsage: %v", ErrInvalidExtension, err)
		}
		purposes = append(purposes, oid.OID())
	}
	return &ExtendedKeyUsageExtension{critical: critical, purposes: purposes}, nil
}

// --- 5. SubjectKeyIdentifierExtension ---

// SubjectKeyIdentifierExtension implements RFC 5280 §4.2.1.2.
type SubjectKeyIdentifierExtension struct {
	critical bool
	keyID    []byte
}

// NewSubjectKeyIdentifier creates a SubjectKeyIdentifierExtension.
func NewSubjectKeyIdentifier(critical bool, keyID []byte) *SubjectKeyIdentifierExtension {
	return &SubjectKeyIdentifierExtension{critical: critical, keyID: bytes.Clone(keyID)}
}

func (s *SubjectKeyIdentifierExtension) OID() string    { return OIDExtSubjectKeyIdentifier }
func (s *SubjectKeyIdentifierExtension) Critical() bool { return s.critical }
func (s *SubjectKeyIdentifierExtension) KeyID() []byte  { return bytes.Clone(s.keyID) }
func (s *SubjectKeyIdentifierExtension) ValueDER() ([]byte, error) {
	return asn1.NewOctetString(s.keyID).ToDER()
}
func (s *SubjectKeyIdentifierExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(s) }

func decodeSubjectKeyIdentifier(critical bool, der []byte) (*SubjectKeyIdentifierExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: subjectKeyIdentifier: %v", ErrInvalidExtension, err)
	}
	os, err := u.AsOctetString()
	if err != nil {
		return nil, fmt.Errorf("%w: subjectKeyIdentifier: %v", ErrInvalidExtension, err)
	}
	return NewSubjectKeyIdentifier(critical, os.Bytes()), nil
}

// --- 6. AuthorityKeyIdentifierExtension ---

// AuthorityKeyIdentifierExtension implements RFC 5280 §4.2.1.1.
type AuthorityKeyIdentifierExtension struct {
	critical bool
	keyID    []byte
	issuer   *GeneralNames
	serial   *big.Int
}

// NewAuthorityKeyIdentifier creates an AuthorityKeyIdentifierExtension.
func NewAuthorityKeyIdentifier(critical bool, keyID []byte, issuer *GeneralNames, serial *big.Int) *AuthorityKeyIdentifierExtension {
	var ser *big.Int
	if serial != nil {
		ser = new(big.Int).Set(serial)
	}
	return &AuthorityKeyIdentifierExtension{
		critical: critical,
		keyID:    bytes.Clone(keyID),
		issuer:   issuer,
		serial:   ser,
	}
}

// AuthorityKeyIdentifierFromPublicKeyInfo computes a non-critical AKI from pki.
func AuthorityKeyIdentifierFromPublicKeyInfo(pki *cryptotypes.PublicKeyInfo) *AuthorityKeyIdentifierExtension {
	return NewAuthorityKeyIdentifier(false, pki.KeyIdentifier(), nil, nil)
}

func (a *AuthorityKeyIdentifierExtension) OID() string           { return OIDExtAuthorityKeyIdentifier }
func (a *AuthorityKeyIdentifierExtension) Critical() bool        { return a.critical }
func (a *AuthorityKeyIdentifierExtension) HasKeyID() bool        { return len(a.keyID) > 0 }
func (a *AuthorityKeyIdentifierExtension) KeyID() []byte         { return bytes.Clone(a.keyID) }
func (a *AuthorityKeyIdentifierExtension) Issuer() *GeneralNames { return a.issuer }
func (a *AuthorityKeyIdentifierExtension) Serial() *big.Int {
	if a.serial == nil {
		return nil
	}
	return new(big.Int).Set(a.serial)
}

func (a *AuthorityKeyIdentifierExtension) ValueDER() ([]byte, error) {
	var elems []asn1.Element
	if len(a.keyID) > 0 {
		elems = append(elems, asn1.NewImplicitlyTagged(0, asn1.NewOctetString(a.keyID)))
	}
	if a.issuer != nil {
		gSeq, err := a.issuer.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(1, gSeq))
	}
	if a.serial != nil {
		elems = append(elems, asn1.NewImplicitlyTagged(2, asn1.NewIntegerBig(a.serial)))
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (a *AuthorityKeyIdentifierExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(a) }

func decodeAuthorityKeyIdentifier(critical bool, der []byte) (*AuthorityKeyIdentifierExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: authorityKeyIdentifier: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: authorityKeyIdentifier: %v", ErrInvalidExtension, err)
	}
	if err := seq.AssertTaggedFields("AuthorityKeyIdentifier", 0, 0, 1, 2); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
	}
	ext := &AuthorityKeyIdentifierExtension{critical: critical}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp, err := t0.Implicit(asn1.TagOctetString)
		if err != nil {
			return nil, fmt.Errorf("%w: authorityKeyIdentifier [0]: %v", ErrInvalidExtension, err)
		}
		os, err := imp.AsOctetString()
		if err != nil {
			return nil, fmt.Errorf("%w: authorityKeyIdentifier [0]: %v", ErrInvalidExtension, err)
		}
		ext.keyID = os.Bytes()
	}
	if seq.HasTagged(1) {
		t1, _ := seq.GetTagged(1)
		imp, err := t1.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: authorityKeyIdentifier [1]: %v", ErrInvalidExtension, err)
		}
		gSeq, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: authorityKeyIdentifier [1]: %v", ErrInvalidExtension, err)
		}
		gn, err := GeneralNamesFromASN1(gSeq)
		if err != nil {
			return nil, fmt.Errorf("%w: authorityKeyIdentifier [1]: %v", ErrInvalidExtension, err)
		}
		ext.issuer = gn
	}
	if seq.HasTagged(2) {
		t2, _ := seq.GetTagged(2)
		imp, err := t2.Implicit(asn1.TagInteger)
		if err != nil {
			return nil, fmt.Errorf("%w: authorityKeyIdentifier [2]: %v", ErrInvalidExtension, err)
		}
		iv, err := imp.AsInteger()
		if err != nil {
			return nil, fmt.Errorf("%w: authorityKeyIdentifier [2]: %v", ErrInvalidExtension, err)
		}
		ext.serial = iv.BigInt()
	}
	return ext, nil
}

// --- 7 & 8. SubjectAlternativeName / IssuerAlternativeName ---

// AlternativeNameExtension implements Subject Alternative Name (2.5.29.17) and
// Issuer Alternative Name (2.5.29.18).
type AlternativeNameExtension struct {
	oid      string
	critical bool
	names    *GeneralNames
}

// NewSubjectAlternativeName creates a SAN extension.
func NewSubjectAlternativeName(critical bool, names *GeneralNames) *AlternativeNameExtension {
	return &AlternativeNameExtension{oid: OIDExtSubjectAltName, critical: critical, names: names}
}

// NewIssuerAlternativeName creates an IAN extension.
func NewIssuerAlternativeName(critical bool, names *GeneralNames) *AlternativeNameExtension {
	return &AlternativeNameExtension{oid: OIDExtIssuerAltName, critical: critical, names: names}
}

func (a *AlternativeNameExtension) OID() string          { return a.oid }
func (a *AlternativeNameExtension) Critical() bool       { return a.critical }
func (a *AlternativeNameExtension) Names() *GeneralNames { return a.names }
func (a *AlternativeNameExtension) ValueDER() ([]byte, error) {
	seq, err := a.names.ToASN1()
	if err != nil {
		return nil, err
	}
	return seq.ToDER()
}
func (a *AlternativeNameExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(a) }

func decodeSAN(oid string, critical bool, der []byte) (*AlternativeNameExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: altName: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: altName: %v", ErrInvalidExtension, err)
	}
	gn, err := GeneralNamesFromASN1(seq)
	if err != nil {
		return nil, fmt.Errorf("%w: altName: %v", ErrInvalidExtension, err)
	}
	return &AlternativeNameExtension{oid: oid, critical: critical, names: gn}, nil
}

// --- 9. NameConstraintsExtension ---

// GeneralSubtree represents an RFC 5280 §4.2.1.10 GeneralSubtree entry.
type GeneralSubtree struct {
	Base *GeneralName
	Min  int
	Max  *int
}

// ToASN1 encodes s as `SEQUENCE { base GeneralName, [0] minimum DEFAULT 0, [1] maximum OPTIONAL }`.
func (s GeneralSubtree) ToASN1() (*asn1.Sequence, error) {
	if s.Base == nil {
		return nil, fmt.Errorf("%w: GeneralSubtree missing base", ErrInvalidExtension)
	}
	baseEl, err := s.Base.ToASN1()
	if err != nil {
		return nil, err
	}
	elems := []asn1.Element{baseEl}
	if s.Min != 0 {
		elems = append(elems, asn1.NewImplicitlyTagged(0, asn1.NewInteger(int64(s.Min))))
	}
	if s.Max != nil {
		elems = append(elems, asn1.NewImplicitlyTagged(1, asn1.NewInteger(int64(*s.Max))))
	}
	return asn1.NewSequence(elems...), nil
}

func generalSubtreeFromASN1(seq *asn1.Sequence) (GeneralSubtree, error) {
	if seq == nil || seq.Len() < 1 {
		return GeneralSubtree{}, fmt.Errorf("%w: GeneralSubtree must have at least 1 element", ErrInvalidExtension)
	}
	if err := seq.AssertTaggedFields("GeneralSubtree", 1, 0, 1); err != nil {
		return GeneralSubtree{}, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
	}
	el0, _ := seq.At(0)
	te, err := el0.AsTagged()
	if err != nil {
		return GeneralSubtree{}, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
	}
	base, err := GeneralNameFromASN1(te)
	if err != nil {
		return GeneralSubtree{}, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
	}
	st := GeneralSubtree{Base: base}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp, err := t0.Implicit(asn1.TagInteger)
		if err != nil {
			return GeneralSubtree{}, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		iv, err := imp.AsInteger()
		if err != nil {
			return GeneralSubtree{}, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		v, err := iv.Int()
		if err != nil || v < 0 {
			return GeneralSubtree{}, fmt.Errorf("%w: GeneralSubtree minimum must be non-negative", ErrInvalidExtension)
		}
		st.Min = v
	}
	if seq.HasTagged(1) {
		t1, _ := seq.GetTagged(1)
		imp, err := t1.Implicit(asn1.TagInteger)
		if err != nil {
			return GeneralSubtree{}, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		iv, err := imp.AsInteger()
		if err != nil {
			return GeneralSubtree{}, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		v, err := iv.Int()
		if err != nil || v < 0 {
			return GeneralSubtree{}, fmt.Errorf("%w: GeneralSubtree maximum must be non-negative", ErrInvalidExtension)
		}
		st.Max = &v
	}
	return st, nil
}

// NameConstraintsExtension implements RFC 5280 §4.2.1.10 Name Constraints.
type NameConstraintsExtension struct {
	critical  bool
	permitted []GeneralSubtree
	excluded  []GeneralSubtree
}

// NewNameConstraints creates a NameConstraintsExtension.
func NewNameConstraints(critical bool, permitted, excluded []GeneralSubtree) *NameConstraintsExtension {
	return &NameConstraintsExtension{
		critical:  critical,
		permitted: slices.Clone(permitted),
		excluded:  slices.Clone(excluded),
	}
}

func (n *NameConstraintsExtension) OID() string                 { return OIDExtNameConstraints }
func (n *NameConstraintsExtension) Critical() bool              { return n.critical }
func (n *NameConstraintsExtension) Permitted() []GeneralSubtree { return slices.Clone(n.permitted) }
func (n *NameConstraintsExtension) Excluded() []GeneralSubtree  { return slices.Clone(n.excluded) }

func (n *NameConstraintsExtension) ValueDER() ([]byte, error) {
	var elems []asn1.Element
	if len(n.permitted) > 0 {
		sub, err := encodeSubtrees(n.permitted)
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(0, sub))
	}
	if len(n.excluded) > 0 {
		sub, err := encodeSubtrees(n.excluded)
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(1, sub))
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (n *NameConstraintsExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(n) }

func encodeSubtrees(subtrees []GeneralSubtree) (*asn1.Sequence, error) {
	elems := make([]asn1.Element, len(subtrees))
	for i, s := range subtrees {
		seq, err := s.ToASN1()
		if err != nil {
			return nil, err
		}
		elems[i] = seq
	}
	return asn1.NewSequence(elems...), nil
}

func decodeSubtrees(seq *asn1.Sequence) ([]GeneralSubtree, error) {
	if seq == nil || seq.Len() == 0 {
		return nil, fmt.Errorf("%w: GeneralSubtrees must be non-empty", ErrInvalidExtension)
	}
	out := make([]GeneralSubtree, 0, seq.Len())
	for _, el := range seq.Elements() {
		subSeq, err := el.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		st, err := generalSubtreeFromASN1(subSeq)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

func decodeNameConstraints(critical bool, der []byte) (*NameConstraintsExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: nameConstraints: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: nameConstraints: %v", ErrInvalidExtension, err)
	}
	if err := seq.AssertTaggedFields("NameConstraints", 0, 0, 1); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
	}
	ext := &NameConstraintsExtension{critical: critical}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp, err := t0.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: nameConstraints [0]: %v", ErrInvalidExtension, err)
		}
		subSeq, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: nameConstraints [0]: %v", ErrInvalidExtension, err)
		}
		ext.permitted, err = decodeSubtrees(subSeq)
		if err != nil {
			return nil, err
		}
	}
	if seq.HasTagged(1) {
		t1, _ := seq.GetTagged(1)
		imp, err := t1.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: nameConstraints [1]: %v", ErrInvalidExtension, err)
		}
		subSeq, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: nameConstraints [1]: %v", ErrInvalidExtension, err)
		}
		ext.excluded, err = decodeSubtrees(subSeq)
		if err != nil {
			return nil, err
		}
	}
	return ext, nil
}

// --- 10. CertificatePoliciesExtension ---

// PolicyQualifier represents a PolicyQualifierInfo `{ policyQualifierId OID, qualifier ANY }`.
type PolicyQualifier struct {
	OID       string
	Qualifier asn1.Element
}

// PolicyInformation represents a single RFC 5280 §4.2.1.4 PolicyInformation entry.
type PolicyInformation struct {
	OID        string
	Qualifiers []PolicyQualifier
}

// IsAnyPolicy reports whether p is the wildcard OIDAnyPolicy (2.5.29.32.0).
func (p PolicyInformation) IsAnyPolicy() bool { return p.OID == OIDAnyPolicy }

// CertificatePoliciesExtension implements RFC 5280 §4.2.1.4 Certificate Policies.
type CertificatePoliciesExtension struct {
	critical bool
	policies []PolicyInformation
}

// NewCertificatePolicies creates a CertificatePoliciesExtension.
func NewCertificatePolicies(critical bool, policies ...PolicyInformation) (*CertificatePoliciesExtension, error) {
	if len(policies) == 0 {
		return nil, fmt.Errorf("%w: certificatePolicies must be non-empty", ErrInvalidExtension)
	}
	return &CertificatePoliciesExtension{critical: critical, policies: slices.Clone(policies)}, nil
}

func (c *CertificatePoliciesExtension) OID() string    { return OIDExtCertificatePolicies }
func (c *CertificatePoliciesExtension) Critical() bool { return c.critical }
func (c *CertificatePoliciesExtension) Policies() []PolicyInformation {
	return slices.Clone(c.policies)
}

func (c *CertificatePoliciesExtension) ValueDER() ([]byte, error) {
	elems := make([]asn1.Element, len(c.policies))
	for i, p := range c.policies {
		oidEl, err := asn1.NewObjectIdentifier(p.OID)
		if err != nil {
			return nil, err
		}
		pe := []asn1.Element{oidEl}
		if len(p.Qualifiers) > 0 {
			qElems := make([]asn1.Element, len(p.Qualifiers))
			for j, q := range p.Qualifiers {
				qOID, err := asn1.NewObjectIdentifier(q.OID)
				if err != nil {
					return nil, err
				}
				qElems[j] = asn1.NewSequence(qOID, q.Qualifier)
			}
			pe = append(pe, asn1.NewSequence(qElems...))
		}
		elems[i] = asn1.NewSequence(pe...)
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (c *CertificatePoliciesExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(c) }

func decodeCertificatePolicies(critical bool, der []byte) (*CertificatePoliciesExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: certificatePolicies: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil || seq.Len() == 0 {
		return nil, fmt.Errorf("%w: certificatePolicies must be non-empty SEQUENCE", ErrInvalidExtension)
	}
	policies := make([]PolicyInformation, 0, seq.Len())
	for _, el := range seq.Elements() {
		pSeq, err := el.AsSequence()
		if err != nil || pSeq.Len() < 1 || pSeq.Len() > 2 {
			return nil, fmt.Errorf("%w: invalid PolicyInformation", ErrInvalidExtension)
		}
		el0, _ := pSeq.At(0)
		oidEl, err := el0.AsObjectIdentifier()
		if err != nil {
			return nil, fmt.Errorf("%w: PolicyInformation OID: %v", ErrInvalidExtension, err)
		}
		pi := PolicyInformation{OID: oidEl.OID()}
		if pSeq.Len() == 2 {
			el1, _ := pSeq.At(1)
			qSeq, err := el1.AsSequence()
			if err != nil || qSeq.Len() == 0 {
				return nil, fmt.Errorf("%w: invalid PolicyQualifiers", ErrInvalidExtension)
			}
			for _, qEl := range qSeq.Elements() {
				qi, err := qEl.AsSequence()
				if err != nil || qi.Len() != 2 {
					return nil, fmt.Errorf("%w: PolicyQualifierInfo must have 2 elements", ErrInvalidExtension)
				}
				q0, _ := qi.At(0)
				qOID, err := q0.AsObjectIdentifier()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
				}
				q1, _ := qi.At(1)
				pi.Qualifiers = append(pi.Qualifiers, PolicyQualifier{OID: qOID.OID(), Qualifier: q1.Element()})
			}
		}
		policies = append(policies, pi)
	}
	return &CertificatePoliciesExtension{critical: critical, policies: policies}, nil
}

// --- 11. PolicyMappingsExtension ---

// PolicyMapping pairs an issuerDomainPolicy OID with a subjectDomainPolicy OID.
type PolicyMapping struct {
	IssuerDomainPolicy  string
	SubjectDomainPolicy string
}

// PolicyMappingsExtension implements RFC 5280 §4.2.1.5 Policy Mappings.
type PolicyMappingsExtension struct {
	critical bool
	mappings []PolicyMapping
}

// NewPolicyMappings creates a PolicyMappingsExtension.
func NewPolicyMappings(critical bool, mappings ...PolicyMapping) (*PolicyMappingsExtension, error) {
	if len(mappings) == 0 {
		return nil, fmt.Errorf("%w: policyMappings must be non-empty", ErrInvalidExtension)
	}
	return &PolicyMappingsExtension{critical: critical, mappings: slices.Clone(mappings)}, nil
}

func (p *PolicyMappingsExtension) OID() string               { return OIDExtPolicyMappings }
func (p *PolicyMappingsExtension) Critical() bool            { return p.critical }
func (p *PolicyMappingsExtension) Mappings() []PolicyMapping { return slices.Clone(p.mappings) }

// HasAnyPolicyMapping reports whether either side of any mapping is anyPolicy.
func (p *PolicyMappingsExtension) HasAnyPolicyMapping() bool {
	for _, m := range p.mappings {
		if m.IssuerDomainPolicy == OIDAnyPolicy || m.SubjectDomainPolicy == OIDAnyPolicy {
			return true
		}
	}
	return false
}

// FlattenedMappings groups subjectDomainPolicy OIDs by issuerDomainPolicy OID.
func (p *PolicyMappingsExtension) FlattenedMappings() map[string][]string {
	out := make(map[string][]string)
	for _, m := range p.mappings {
		out[m.IssuerDomainPolicy] = append(out[m.IssuerDomainPolicy], m.SubjectDomainPolicy)
	}
	return out
}

func (p *PolicyMappingsExtension) ValueDER() ([]byte, error) {
	elems := make([]asn1.Element, len(p.mappings))
	for i, m := range p.mappings {
		iOID, err := asn1.NewObjectIdentifier(m.IssuerDomainPolicy)
		if err != nil {
			return nil, err
		}
		sOID, err := asn1.NewObjectIdentifier(m.SubjectDomainPolicy)
		if err != nil {
			return nil, err
		}
		elems[i] = asn1.NewSequence(iOID, sOID)
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (p *PolicyMappingsExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(p) }

func decodePolicyMappings(critical bool, der []byte) (*PolicyMappingsExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: policyMappings: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil || seq.Len() == 0 {
		return nil, fmt.Errorf("%w: policyMappings must be non-empty SEQUENCE", ErrInvalidExtension)
	}
	mappings := make([]PolicyMapping, 0, seq.Len())
	for _, el := range seq.Elements() {
		mSeq, err := el.AsSequence()
		if err != nil || mSeq.Len() != 2 {
			return nil, fmt.Errorf("%w: PolicyMapping must have 2 elements", ErrInvalidExtension)
		}
		el0, _ := mSeq.At(0)
		iOID, err := el0.AsObjectIdentifier()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		el1, _ := mSeq.At(1)
		sOID, err := el1.AsObjectIdentifier()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		mappings = append(mappings, PolicyMapping{
			IssuerDomainPolicy:  iOID.OID(),
			SubjectDomainPolicy: sOID.OID(),
		})
	}
	return &PolicyMappingsExtension{critical: critical, mappings: mappings}, nil
}

// --- 12. PolicyConstraintsExtension ---

// PolicyConstraintsExtension implements RFC 5280 §4.2.1.11 Policy Constraints.
type PolicyConstraintsExtension struct {
	critical              bool
	requireExplicitPolicy *int
	inhibitPolicyMapping  *int
}

// NewPolicyConstraints creates a PolicyConstraintsExtension.
func NewPolicyConstraints(critical bool, requireExplicit, inhibitMapping *int) *PolicyConstraintsExtension {
	ext := &PolicyConstraintsExtension{critical: critical}
	if requireExplicit != nil {
		v := *requireExplicit
		ext.requireExplicitPolicy = &v
	}
	if inhibitMapping != nil {
		v := *inhibitMapping
		ext.inhibitPolicyMapping = &v
	}
	return ext
}

func (p *PolicyConstraintsExtension) OID() string                 { return OIDExtPolicyConstraints }
func (p *PolicyConstraintsExtension) Critical() bool              { return p.critical }
func (p *PolicyConstraintsExtension) RequireExplicitPolicy() *int { return p.requireExplicitPolicy }
func (p *PolicyConstraintsExtension) InhibitPolicyMapping() *int  { return p.inhibitPolicyMapping }

func (p *PolicyConstraintsExtension) ValueDER() ([]byte, error) {
	var elems []asn1.Element
	if p.requireExplicitPolicy != nil {
		elems = append(elems, asn1.NewImplicitlyTagged(0, asn1.NewInteger(int64(*p.requireExplicitPolicy))))
	}
	if p.inhibitPolicyMapping != nil {
		elems = append(elems, asn1.NewImplicitlyTagged(1, asn1.NewInteger(int64(*p.inhibitPolicyMapping))))
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (p *PolicyConstraintsExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(p) }

func decodePolicyConstraints(critical bool, der []byte) (*PolicyConstraintsExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: policyConstraints: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: policyConstraints: %v", ErrInvalidExtension, err)
	}
	if err := seq.AssertTaggedFields("PolicyConstraints", 0, 0, 1); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
	}
	ext := &PolicyConstraintsExtension{critical: critical}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp, err := t0.Implicit(asn1.TagInteger)
		if err != nil {
			return nil, fmt.Errorf("%w: policyConstraints [0]: %v", ErrInvalidExtension, err)
		}
		iv, err := imp.AsInteger()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		v, err := iv.Int()
		if err != nil || v < 0 {
			return nil, fmt.Errorf("%w: requireExplicitPolicy must be non-negative", ErrInvalidExtension)
		}
		ext.requireExplicitPolicy = &v
	}
	if seq.HasTagged(1) {
		t1, _ := seq.GetTagged(1)
		imp, err := t1.Implicit(asn1.TagInteger)
		if err != nil {
			return nil, fmt.Errorf("%w: policyConstraints [1]: %v", ErrInvalidExtension, err)
		}
		iv, err := imp.AsInteger()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		v, err := iv.Int()
		if err != nil || v < 0 {
			return nil, fmt.Errorf("%w: inhibitPolicyMapping must be non-negative", ErrInvalidExtension)
		}
		ext.inhibitPolicyMapping = &v
	}
	return ext, nil
}

// --- 13. InhibitAnyPolicyExtension ---

// InhibitAnyPolicyExtension implements RFC 5280 §4.2.1.14 Inhibit anyPolicy.
type InhibitAnyPolicyExtension struct {
	critical  bool
	skipCerts int
}

// NewInhibitAnyPolicy creates an InhibitAnyPolicyExtension.
func NewInhibitAnyPolicy(critical bool, skipCerts int) (*InhibitAnyPolicyExtension, error) {
	if skipCerts < 0 {
		return nil, fmt.Errorf("%w: skipCerts must be non-negative", ErrInvalidExtension)
	}
	return &InhibitAnyPolicyExtension{critical: critical, skipCerts: skipCerts}, nil
}

func (i *InhibitAnyPolicyExtension) OID() string    { return OIDExtInhibitAnyPolicy }
func (i *InhibitAnyPolicyExtension) Critical() bool { return i.critical }
func (i *InhibitAnyPolicyExtension) SkipCerts() int { return i.skipCerts }
func (i *InhibitAnyPolicyExtension) ValueDER() ([]byte, error) {
	return asn1.NewInteger(int64(i.skipCerts)).ToDER()
}
func (i *InhibitAnyPolicyExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(i) }

func decodeInhibitAnyPolicy(critical bool, der []byte) (*InhibitAnyPolicyExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: inhibitAnyPolicy: %v", ErrInvalidExtension, err)
	}
	iv, err := u.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: inhibitAnyPolicy: %v", ErrInvalidExtension, err)
	}
	n, err := iv.Int()
	if err != nil || n < 0 {
		return nil, fmt.Errorf("%w: inhibitAnyPolicy skipCerts must be non-negative", ErrInvalidExtension)
	}
	return &InhibitAnyPolicyExtension{critical: critical, skipCerts: n}, nil
}

// --- 14 & 15. CRLDistributionPoints / FreshestCRL ---

// DistributionPoint represents a single RFC 5280 §4.2.1.13 DistributionPoint.
type DistributionPoint struct {
	FullName     *GeneralNames
	RelativeName *x501.RDN
	Reasons      *uint16
	CRLIssuer    *GeneralNames
}

// CRLDistributionPointsExtension implements CRL Distribution Points (2.5.29.31)
// and Freshest CRL (2.5.29.46).
type CRLDistributionPointsExtension struct {
	oid      string
	critical bool
	points   []DistributionPoint
}

// NewCRLDistributionPoints creates a CRLDistributionPointsExtension.
func NewCRLDistributionPoints(critical bool, points ...DistributionPoint) (*CRLDistributionPointsExtension, error) {
	if len(points) == 0 {
		return nil, fmt.Errorf("%w: CRLDistributionPoints must be non-empty", ErrInvalidExtension)
	}
	return &CRLDistributionPointsExtension{oid: OIDExtCRLDistributionPoints, critical: critical, points: slices.Clone(points)}, nil
}

// NewFreshestCRL creates a FreshestCRLExtension.
func NewFreshestCRL(critical bool, points ...DistributionPoint) (*CRLDistributionPointsExtension, error) {
	if len(points) == 0 {
		return nil, fmt.Errorf("%w: FreshestCRL must be non-empty", ErrInvalidExtension)
	}
	return &CRLDistributionPointsExtension{oid: OIDExtFreshestCRL, critical: critical, points: slices.Clone(points)}, nil
}

func (c *CRLDistributionPointsExtension) OID() string                 { return c.oid }
func (c *CRLDistributionPointsExtension) Critical() bool              { return c.critical }
func (c *CRLDistributionPointsExtension) Points() []DistributionPoint { return slices.Clone(c.points) }

func (c *CRLDistributionPointsExtension) ValueDER() ([]byte, error) {
	elems := make([]asn1.Element, len(c.points))
	for i, dp := range c.points {
		var dpElems []asn1.Element
		if dp.FullName != nil {
			fn, err := dp.FullName.ToASN1()
			if err != nil {
				return nil, err
			}
			dpElems = append(dpElems, asn1.NewExplicitlyTagged(0, asn1.NewImplicitlyTagged(0, fn)))
		} else if dp.RelativeName != nil {
			rn, err := dp.RelativeName.ToASN1()
			if err != nil {
				return nil, err
			}
			dpElems = append(dpElems, asn1.NewExplicitlyTagged(0, asn1.NewImplicitlyTagged(1, rn)))
		}
		if dp.Reasons != nil {
			bs := asn1.NewFlags(uint64(*dp.Reasons), 9).BitString().WithoutTrailingZeroes()
			dpElems = append(dpElems, asn1.NewImplicitlyTagged(1, bs))
		}
		if dp.CRLIssuer != nil {
			ci, err := dp.CRLIssuer.ToASN1()
			if err != nil {
				return nil, err
			}
			dpElems = append(dpElems, asn1.NewImplicitlyTagged(2, ci))
		}
		elems[i] = asn1.NewSequence(dpElems...)
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (c *CRLDistributionPointsExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(c) }

func decodeCRLDistributionPoints(oid string, critical bool, der []byte) (*CRLDistributionPointsExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: crlDistributionPoints: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil || seq.Len() == 0 {
		return nil, fmt.Errorf("%w: crlDistributionPoints must be non-empty SEQUENCE", ErrInvalidExtension)
	}
	points := make([]DistributionPoint, 0, seq.Len())
	for _, el := range seq.Elements() {
		dpSeq, err := el.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		if err := dpSeq.AssertTaggedFields("DistributionPoint", 0, 0, 1, 2); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		var dp DistributionPoint
		if dpSeq.HasTagged(0) {
			t0, _ := dpSeq.GetTagged(0)
			exp, err := t0.Explicit()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
			dpn, err := exp.AsTagged()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
			switch dpn.Tag() {
			case 0:
				imp, err := dpn.Implicit(asn1.TagSequence)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
				}
				gSeq, err := imp.AsSequence()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
				}
				dp.FullName, err = GeneralNamesFromASN1(gSeq)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
				}
			case 1:
				imp, err := dpn.Implicit(asn1.TagSet)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
				}
				rSet, err := imp.AsSet()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
				}
				dp.RelativeName, err = x501.RDNFromASN1(rSet)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
				}
			default:
				return nil, fmt.Errorf("%w: unknown DistributionPointName tag %d", ErrInvalidExtension, dpn.Tag())
			}
		}
		if dpSeq.HasTagged(1) {
			t1, _ := dpSeq.GetTagged(1)
			imp, err := t1.Implicit(asn1.TagBitString)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
			bs, err := imp.AsBitString()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
			v := uint16(asn1.FlagsFromBitString(bs, 9).Mask())
			dp.Reasons = &v
		}
		if dpSeq.HasTagged(2) {
			t2, _ := dpSeq.GetTagged(2)
			imp, err := t2.Implicit(asn1.TagSequence)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
			gSeq, err := imp.AsSequence()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
			dp.CRLIssuer, err = GeneralNamesFromASN1(gSeq)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
		}
		points = append(points, dp)
	}
	return &CRLDistributionPointsExtension{oid: oid, critical: critical, points: points}, nil
}

// --- 16 & 17. AuthorityInformationAccess / SubjectInformationAccess ---

// AccessDescription pairs an accessMethod OID with an accessLocation GeneralName.
type AccessDescription struct {
	Method   string
	Location *GeneralName
}

// InfoAccessExtension implements Authority Information Access (1.3.6.1.5.5.7.1.1)
// and Subject Information Access (1.3.6.1.5.5.7.1.11).
type InfoAccessExtension struct {
	oid          string
	critical     bool
	descriptions []AccessDescription
}

// NewAuthorityInfoAccess creates an AuthorityInformationAccessExtension.
func NewAuthorityInfoAccess(critical bool, descs ...AccessDescription) *InfoAccessExtension {
	return &InfoAccessExtension{oid: OIDExtAuthorityInfoAccess, critical: critical, descriptions: slices.Clone(descs)}
}

// NewSubjectInfoAccess creates a SubjectInformationAccessExtension.
func NewSubjectInfoAccess(critical bool, descs ...AccessDescription) *InfoAccessExtension {
	return &InfoAccessExtension{oid: OIDExtSubjectInfoAccess, critical: critical, descriptions: slices.Clone(descs)}
}

func (a *InfoAccessExtension) OID() string                       { return a.oid }
func (a *InfoAccessExtension) Critical() bool                    { return a.critical }
func (a *InfoAccessExtension) Descriptions() []AccessDescription { return slices.Clone(a.descriptions) }

func (a *InfoAccessExtension) ValueDER() ([]byte, error) {
	elems := make([]asn1.Element, len(a.descriptions))
	for i, d := range a.descriptions {
		oidEl, err := asn1.NewObjectIdentifier(d.Method)
		if err != nil {
			return nil, err
		}
		loc, err := d.Location.ToASN1()
		if err != nil {
			return nil, err
		}
		elems[i] = asn1.NewSequence(oidEl, loc)
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (a *InfoAccessExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(a) }

func decodeInfoAccess(oid string, critical bool, der []byte) (*InfoAccessExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: infoAccess: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: infoAccess: %v", ErrInvalidExtension, err)
	}
	descs := make([]AccessDescription, 0, seq.Len())
	for _, el := range seq.Elements() {
		dSeq, err := el.AsSequence()
		if err != nil || dSeq.Len() != 2 {
			return nil, fmt.Errorf("%w: AccessDescription must have 2 elements", ErrInvalidExtension)
		}
		el0, _ := dSeq.At(0)
		mOID, err := el0.AsObjectIdentifier()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		el1, _ := dSeq.At(1)
		te, err := el1.AsTagged()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		loc, err := GeneralNameFromASN1(te)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		descs = append(descs, AccessDescription{Method: mOID.OID(), Location: loc})
	}
	return &InfoAccessExtension{oid: oid, critical: critical, descriptions: descs}, nil
}

// --- 18. SubjectDirectoryAttributesExtension ---

// SubjectDirectoryAttributesExtension implements RFC 5280 §4.2.1.8.
type SubjectDirectoryAttributesExtension struct {
	critical bool
	attrs    []*x501.Attribute
}

// NewSubjectDirectoryAttributes creates a SubjectDirectoryAttributesExtension.
func NewSubjectDirectoryAttributes(critical bool, attrs ...*x501.Attribute) (*SubjectDirectoryAttributesExtension, error) {
	if len(attrs) == 0 {
		return nil, fmt.Errorf("%w: subjectDirectoryAttributes must be non-empty", ErrInvalidExtension)
	}
	return &SubjectDirectoryAttributesExtension{critical: critical, attrs: slices.Clone(attrs)}, nil
}

func (s *SubjectDirectoryAttributesExtension) OID() string    { return OIDExtSubjectDirectoryAttributes }
func (s *SubjectDirectoryAttributesExtension) Critical() bool { return s.critical }
func (s *SubjectDirectoryAttributesExtension) Attributes() []*x501.Attribute {
	return slices.Clone(s.attrs)
}

func (s *SubjectDirectoryAttributesExtension) ValueDER() ([]byte, error) {
	elems := make([]asn1.Element, len(s.attrs))
	for i, a := range s.attrs {
		seq, err := a.ToASN1()
		if err != nil {
			return nil, err
		}
		elems[i] = seq
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (s *SubjectDirectoryAttributesExtension) ToASN1() (*asn1.Sequence, error) {
	return extensionToASN1(s)
}

func decodeSubjectDirectoryAttributes(critical bool, der []byte) (*SubjectDirectoryAttributesExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: subjectDirectoryAttributes: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil || seq.Len() == 0 {
		return nil, fmt.Errorf("%w: subjectDirectoryAttributes must be non-empty SEQUENCE", ErrInvalidExtension)
	}
	attrs := make([]*x501.Attribute, 0, seq.Len())
	for _, el := range seq.Elements() {
		aSeq, err := el.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		attr, err := x501.AttributeFromASN1(aSeq)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
		}
		attrs = append(attrs, attr)
	}
	return &SubjectDirectoryAttributesExtension{critical: critical, attrs: attrs}, nil
}

// --- 19. NoRevocationAvailableExtension ---

// NoRevocationAvailableExtension implements RFC 5755 §4.3.6 noRevAvail (NULL).
type NoRevocationAvailableExtension struct {
	critical bool
}

// NewNoRevocationAvailable creates a NoRevocationAvailableExtension.
func NewNoRevocationAvailable(critical bool) *NoRevocationAvailableExtension {
	return &NoRevocationAvailableExtension{critical: critical}
}

func (n *NoRevocationAvailableExtension) OID() string                     { return OIDExtNoRevocationAvailable }
func (n *NoRevocationAvailableExtension) Critical() bool                  { return n.critical }
func (n *NoRevocationAvailableExtension) ValueDER() ([]byte, error)       { return asn1.NewNull().ToDER() }
func (n *NoRevocationAvailableExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(n) }

func decodeNoRevocationAvailable(critical bool, der []byte) (*NoRevocationAvailableExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: noRevAvail: %v", ErrInvalidExtension, err)
	}
	if _, err := u.AsNull(); err != nil {
		return nil, fmt.Errorf("%w: noRevAvail must be NULL", ErrInvalidExtension)
	}
	return NewNoRevocationAvailable(critical), nil
}

// --- 20. TargetInformationExtension ---

// Target represents an RFC 5755 §4.3.2 Target CHOICE (`targetName [0]` or `targetGroup [1]`).
type Target struct {
	Type int // 0 = targetName, 1 = targetGroup
	Name *GeneralName
}

// TargetInformationExtension implements RFC 5755 §4.3.2 AC Targeting.
type TargetInformationExtension struct {
	critical bool
	targets  [][]Target // SEQUENCE OF Targets (SEQUENCE OF Target)
}

// NewTargetInformation creates a TargetInformationExtension (typically critical = true).
func NewTargetInformation(critical bool, groups ...[]Target) *TargetInformationExtension {
	copied := make([][]Target, len(groups))
	for i, g := range groups {
		copied[i] = slices.Clone(g)
	}
	return &TargetInformationExtension{critical: critical, targets: copied}
}

func (t *TargetInformationExtension) OID() string        { return OIDExtTargetInformation }
func (t *TargetInformationExtension) Critical() bool     { return t.critical }
func (t *TargetInformationExtension) Groups() [][]Target { return slices.Clone(t.targets) }

func (t *TargetInformationExtension) ValueDER() ([]byte, error) {
	outer := make([]asn1.Element, len(t.targets))
	for i, group := range t.targets {
		inner := make([]asn1.Element, len(group))
		for j, tgt := range group {
			gnEl, err := tgt.Name.ToASN1()
			if err != nil {
				return nil, err
			}
			inner[j] = asn1.NewExplicitlyTagged(tgt.Type, gnEl)
		}
		outer[i] = asn1.NewSequence(inner...)
	}
	return asn1.NewSequence(outer...).ToDER()
}

func (t *TargetInformationExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(t) }

func decodeTargetInformation(critical bool, der []byte) (*TargetInformationExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: targetInformation: %v", ErrInvalidExtension, err)
	}
	outer, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: targetInformation: %v", ErrInvalidExtension, err)
	}
	groups := make([][]Target, 0, outer.Len())
	for _, gEl := range outer.Elements() {
		gSeq, err := gEl.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: targetInformation: %v", ErrInvalidExtension, err)
		}
		var group []Target
		for _, tEl := range gSeq.Elements() {
			te, err := tEl.AsTagged()
			if err != nil {
				return nil, fmt.Errorf("%w: targetInformation: %v", ErrInvalidExtension, err)
			}
			if te.Tag() != 0 && te.Tag() != 1 {
				return nil, fmt.Errorf("%w: unsupported Target tag %d", ErrInvalidExtension, te.Tag())
			}
			exp, err := te.Explicit()
			if err != nil {
				return nil, fmt.Errorf("%w: targetInformation: %v", ErrInvalidExtension, err)
			}
			gnTag, err := exp.AsTagged()
			if err != nil {
				return nil, fmt.Errorf("%w: targetInformation: %v", ErrInvalidExtension, err)
			}
			gn, err := GeneralNameFromASN1(gnTag)
			if err != nil {
				return nil, fmt.Errorf("%w: targetInformation: %v", ErrInvalidExtension, err)
			}
			group = append(group, Target{Type: te.Tag(), Name: gn})
		}
		groups = append(groups, group)
	}
	return &TargetInformationExtension{critical: critical, targets: groups}, nil
}

// --- 21. AAControlsExtension ---

// AAControlsExtension implements RFC 5755 §7.1 Attribute Authority Controls.
type AAControlsExtension struct {
	critical          bool
	pathLen           *int
	permittedAttrs    []string
	excludedAttrs     []string
	permitUnspecified bool
}

// NewAAControls creates an AAControlsExtension.
func NewAAControls(critical bool, pathLen *int, permitted, excluded []string, permitUnspecified bool) *AAControlsExtension {
	var pl *int
	if pathLen != nil {
		v := *pathLen
		pl = &v
	}
	return &AAControlsExtension{
		critical:          critical,
		pathLen:           pl,
		permittedAttrs:    slices.Clone(permitted),
		excludedAttrs:     slices.Clone(excluded),
		permitUnspecified: permitUnspecified,
	}
}

func (a *AAControlsExtension) OID() string              { return OIDExtAAControls }
func (a *AAControlsExtension) Critical() bool           { return a.critical }
func (a *AAControlsExtension) PathLen() *int            { return a.pathLen }
func (a *AAControlsExtension) PermittedAttrs() []string { return slices.Clone(a.permittedAttrs) }
func (a *AAControlsExtension) ExcludedAttrs() []string  { return slices.Clone(a.excludedAttrs) }
func (a *AAControlsExtension) PermitUnspecified() bool  { return a.permitUnspecified }

func (a *AAControlsExtension) ValueDER() ([]byte, error) {
	var elems []asn1.Element
	if a.pathLen != nil {
		elems = append(elems, asn1.NewInteger(int64(*a.pathLen)))
	}
	if len(a.permittedAttrs) > 0 {
		seq, err := oidListSequence(a.permittedAttrs)
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(0, seq))
	}
	if len(a.excludedAttrs) > 0 {
		seq, err := oidListSequence(a.excludedAttrs)
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(1, seq))
	}
	if !a.permitUnspecified {
		elems = append(elems, asn1.NewBoolean(false))
	}
	return asn1.NewSequence(elems...).ToDER()
}

func (a *AAControlsExtension) ToASN1() (*asn1.Sequence, error) { return extensionToASN1(a) }

func oidListSequence(oids []string) (*asn1.Sequence, error) {
	elems := make([]asn1.Element, len(oids))
	for i, o := range oids {
		el, err := asn1.NewObjectIdentifier(o)
		if err != nil {
			return nil, err
		}
		elems[i] = el
	}
	return asn1.NewSequence(elems...), nil
}

func decodeAAControls(critical bool, der []byte) (*AAControlsExtension, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: aaControls: %v", ErrInvalidExtension, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: aaControls: %v", ErrInvalidExtension, err)
	}
	ext := &AAControlsExtension{critical: critical, permitUnspecified: true}
	idx := 0
	if seq.Has(idx, asn1.TagInteger) {
		el, _ := seq.At(idx)
		iv, err := el.AsInteger()
		if err != nil {
			return nil, fmt.Errorf("%w: aaControls: %v", ErrInvalidExtension, err)
		}
		n, err := iv.Int()
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%w: aaControls pathLen must be non-negative", ErrInvalidExtension)
		}
		ext.pathLen = &n
		idx++
	}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp, err := t0.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: aaControls [0]: %v", ErrInvalidExtension, err)
		}
		oSeq, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: aaControls [0]: %v", ErrInvalidExtension, err)
		}
		for _, el := range oSeq.Elements() {
			oid, err := el.AsObjectIdentifier()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
			ext.permittedAttrs = append(ext.permittedAttrs, oid.OID())
		}
		idx++
	}
	if seq.HasTagged(1) {
		t1, _ := seq.GetTagged(1)
		imp, err := t1.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: aaControls [1]: %v", ErrInvalidExtension, err)
		}
		oSeq, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: aaControls [1]: %v", ErrInvalidExtension, err)
		}
		for _, el := range oSeq.Elements() {
			oid, err := el.AsObjectIdentifier()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidExtension, err)
			}
			ext.excludedAttrs = append(ext.excludedAttrs, oid.OID())
		}
		idx++
	}
	if seq.Has(idx, asn1.TagBoolean) {
		el, _ := seq.At(idx)
		bv, err := el.AsBoolean()
		if err != nil {
			return nil, fmt.Errorf("%w: aaControls: %v", ErrInvalidExtension, err)
		}
		ext.permitUnspecified = bv.Value()
		idx++
	}
	if idx != seq.Len() {
		return nil, fmt.Errorf("%w: aaControls has unexpected trailing elements", ErrInvalidExtension)
	}
	return ext, nil
}
