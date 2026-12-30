// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package x501

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
)

// Well-known X.501 / X.520 / PKCS#9 / LDAP attribute type OIDs.
//
// PHP equivalent: SpomkyLabs\Pki\X501\ASN1\AttributeType::OID_*.
const (
	OIDObjectClass            = "2.5.4.0"
	OIDCommonName             = "2.5.4.3"
	OIDSurname                = "2.5.4.4"
	OIDSerialNumber           = "2.5.4.5"
	OIDCountryName            = "2.5.4.6"
	OIDLocalityName           = "2.5.4.7"
	OIDStateOrProvinceName    = "2.5.4.8"
	OIDStreetAddress          = "2.5.4.9"
	OIDOrganizationName       = "2.5.4.10"
	OIDOrganizationalUnitName = "2.5.4.11"
	OIDTitle                  = "2.5.4.12"
	OIDDescription            = "2.5.4.13"
	OIDBusinessCategory       = "2.5.4.15"
	OIDPostalAddress          = "2.5.4.16"
	OIDPostalCode             = "2.5.4.17"
	OIDTelephoneNumber        = "2.5.4.20"
	OIDName                   = "2.5.4.41"
	OIDGivenName              = "2.5.4.42"
	OIDInitials               = "2.5.4.43"
	OIDGenerationQualifier    = "2.5.4.44"
	OIDUniqueIdentifier       = "2.5.4.45"
	OIDDNQualifier            = "2.5.4.46"
	OIDPseudonym              = "2.5.4.65"
	OIDRole                   = "2.5.4.72"
	OIDOrganizationIdentifier = "2.5.4.97"
	OIDClearanceX501          = "2.5.1.5.55"
	OIDEmailAddress           = "1.2.840.113549.1.9.1"
	OIDDomainComponent        = "0.9.2342.19200300.100.1.25"
	OIDUserID                 = "0.9.2342.19200300.100.1.1"
	OIDMail                   = "0.9.2342.19200300.100.1.3"
)

// oidToNames maps attribute OIDs to their primary short name and aliases,
// matching upstream AttributeType::MAP_OID_TO_NAME.
var oidToNames = map[string][]string{
	"0.9.2342.19200300.100.1.1":  {"uid", "userid"},
	"0.9.2342.19200300.100.1.3":  {"mail", "rfc822Mailbox"},
	"0.9.2342.19200300.100.1.25": {"dc", "domainComponent"},
	"0.9.2342.19200300.100.1.43": {"co", "friendlyCountryName"},
	"1.2.840.113549.1.9.1":       {"email", "emailAddress", "pkcs9email"},
	"2.5.4.0":                    {"objectClass"},
	"2.5.4.1":                    {"aliasedObjectName", "aliasedEntryName"},
	"2.5.4.2":                    {"knowledgeInformation"},
	"2.5.4.3":                    {"cn", "commonName"},
	"2.5.4.4":                    {"sn", "surname"},
	"2.5.4.5":                    {"serialNumber"},
	"2.5.4.6":                    {"c", "countryName"},
	"2.5.4.7":                    {"l", "localityName"},
	"2.5.4.8":                    {"st", "stateOrProvinceName"},
	"2.5.4.9":                    {"street", "streetAddress"},
	"2.5.4.10":                   {"o", "organizationName"},
	"2.5.4.11":                   {"ou", "organizationalUnitName"},
	"2.5.4.12":                   {"title"},
	"2.5.4.13":                   {"description"},
	"2.5.4.14":                   {"searchGuide"},
	"2.5.4.15":                   {"businessCategory"},
	"2.5.4.16":                   {"postalAddress"},
	"2.5.4.17":                   {"postalCode"},
	"2.5.4.18":                   {"postOfficeBox"},
	"2.5.4.19":                   {"physicalDeliveryOfficeName"},
	"2.5.4.20":                   {"telephoneNumber"},
	"2.5.4.21":                   {"telexNumber"},
	"2.5.4.22":                   {"teletexTerminalIdentifier"},
	"2.5.4.23":                   {"facsimileTelephoneNumber", "fax"},
	"2.5.4.24":                   {"x121Address"},
	"2.5.4.25":                   {"internationaliSDNNumber"},
	"2.5.4.26":                   {"registeredAddress"},
	"2.5.4.27":                   {"destinationIndicator"},
	"2.5.4.28":                   {"preferredDeliveryMethod"},
	"2.5.4.29":                   {"presentationAddress"},
	"2.5.4.30":                   {"supportedApplicationContext"},
	"2.5.4.31":                   {"member"},
	"2.5.4.32":                   {"owner"},
	"2.5.4.33":                   {"roleOccupant"},
	"2.5.4.34":                   {"seeAlso"},
	"2.5.4.35":                   {"userPassword"},
	"2.5.4.36":                   {"userCertificate"},
	"2.5.4.37":                   {"cACertificate"},
	"2.5.4.38":                   {"authorityRevocationList"},
	"2.5.4.39":                   {"certificateRevocationList"},
	"2.5.4.40":                   {"crossCertificatePair"},
	"2.5.4.41":                   {"name"},
	"2.5.4.42":                   {"givenName", "gn"},
	"2.5.4.43":                   {"initials"},
	"2.5.4.44":                   {"generationQualifier"},
	"2.5.4.45":                   {"x500UniqueIdentifier"},
	"2.5.4.46":                   {"dnQualifier"},
	"2.5.4.47":                   {"enhancedSearchGuide"},
	"2.5.4.48":                   {"protocolInformation"},
	"2.5.4.49":                   {"distinguishedName"},
	"2.5.4.50":                   {"uniqueMember"},
	"2.5.4.51":                   {"houseIdentifier"},
	"2.5.4.52":                   {"supportedAlgorithms"},
	"2.5.4.53":                   {"deltaRevocationList"},
	"2.5.4.54":                   {"dmdName"},
	"2.5.4.65":                   {"pseudonym"},
	"2.5.4.72":                   {"role"},
	"2.5.4.97":                   {"organizationIdentifier"},
	"2.16.840.1.113730.3.1.241":  {"displayName"},
}

var nameToOID map[string]string

func init() {
	nameToOID = make(map[string]string, len(oidToNames)*2)
	for oid, names := range oidToNames {
		for _, n := range names {
			nameToOID[strings.ToLower(n)] = oid
		}
	}
}

// AttributeType represents an X.501 AttributeType OID.
//
// PHP equivalent: SpomkyLabs\Pki\X501\ASN1\AttributeType.
type AttributeType struct {
	oid string
}

// AttributeTypeFromOID creates an AttributeType from a dotted OID.
func AttributeTypeFromOID(oid string) (AttributeType, error) {
	if _, err := asn1.NewObjectIdentifier(oid); err != nil {
		return AttributeType{}, fmt.Errorf("%w: invalid OID %q: %v", ErrInvalidAttribute, oid, err)
	}
	return AttributeType{oid: oid}, nil
}

// AttributeTypeFromName resolves a short name (case-insensitive, e.g. "CN",
// "commonName", "emailAddress") or dotted OID into an AttributeType.
//
// PHP equivalent: AttributeType::fromName().
func AttributeTypeFromName(name string) (AttributeType, error) {
	if oid, ok := nameToOID[strings.ToLower(name)]; ok {
		return AttributeType{oid: oid}, nil
	}
	if _, err := asn1.NewObjectIdentifier(name); err == nil {
		return AttributeType{oid: name}, nil
	}
	return AttributeType{}, fmt.Errorf("%w: unknown attribute name %q", ErrInvalidAttribute, name)
}

// OID returns the dotted OID string.
func (t AttributeType) OID() string { return t.oid }

// Name returns the primary short name if known, or the dotted OID otherwise.
func (t AttributeType) Name() string {
	if names, ok := oidToNames[t.oid]; ok && len(names) > 0 {
		return names[0]
	}
	return t.oid
}

// DefaultStringTag returns the default ASN.1 string tag for t (PrintableString
// for countryName, serialNumber, and dnQualifier; UTF8String otherwise).
func (t AttributeType) DefaultStringTag() int {
	switch t.oid {
	case OIDCountryName, OIDSerialNumber, OIDDNQualifier:
		return asn1.TagPrintableString
	default:
		return asn1.TagUTF8String
	}
}

// ToASN1 encodes t as an ASN.1 OBJECT IDENTIFIER.
func (t AttributeType) ToASN1() (*asn1.ObjectIdentifier, error) {
	return asn1.NewObjectIdentifier(t.oid)
}

// AttributeValue wraps an X.501 attribute value with its owning OID and ASN.1
// representation.
//
// PHP equivalent: SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue.
type AttributeValue struct {
	oid string
	el  asn1.Element
}

// NewAttributeValue wraps el as an AttributeValue for oid.
func NewAttributeValue(oid string, el asn1.Element) (*AttributeValue, error) {
	if el == nil {
		return nil, fmt.Errorf("%w: nil attribute value", ErrInvalidAttribute)
	}
	return &AttributeValue{oid: oid, el: el}, nil
}

// NewStringAttributeValue creates an AttributeValue using the attribute type's
// default ASN.1 string encoding (or explicit tag when tag != 0).
func NewStringAttributeValue(at AttributeType, value string, tag int) (*AttributeValue, error) {
	if tag == 0 {
		tag = at.DefaultStringTag()
	}
	s, err := asn1.NewString(tag, value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttribute, err)
	}
	return &AttributeValue{oid: at.OID(), el: s}, nil
}

// OID returns the attribute type OID.
func (v *AttributeValue) OID() string { return v.oid }

// Element returns the underlying ASN.1 element.
func (v *AttributeValue) Element() asn1.Element { return v.el }

// IdentityText decodes a text attribute for identity comparisons.
func (v *AttributeValue) IdentityText() (string, error) {
	se, ok := v.el.(asn1.StringElement)
	if !ok || v.el.TypeClass() != asn1.ClassUniversal {
		return "", fmt.Errorf("expected a universal string attribute")
	}
	return transcodeToUTF8(v.el.Tag(), se.Bytes())
}

// String returns the string value (transcoded to UTF-8 for supported string
// types, or `#hex` DER for non-string types).
func (v *AttributeValue) String() string {
	if se, ok := v.el.(asn1.StringElement); ok && v.el.TypeClass() == asn1.ClassUniversal {
		if IsTranscodeSupported(v.el.Tag()) {
			if s, err := transcodeToUTF8(v.el.Tag(), se.Bytes()); err == nil {
				return s
			}
		}
		return se.String()
	}
	return v.RFC2253String()
}

// RFC2253String formats v for an RFC 2253 / RFC 4514 DN string.
//
// PHP equivalent: AttributeValue::rfc2253String().
func (v *AttributeValue) RFC2253String() string {
	if se, ok := v.el.(asn1.StringElement); ok && v.el.TypeClass() == asn1.ClassUniversal {
		switch v.el.Tag() {
		case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String,
			asn1.TagVisibleString, asn1.TagNumericString, asn1.TagBMPString, asn1.TagUniversalString:
			if IsTranscodeSupported(v.el.Tag()) {
				if s, err := transcodeToUTF8(v.el.Tag(), se.Bytes()); err == nil {
					return EscapeDNString(s)
				}
			}
			return EscapeDNString(se.String())
		}
	}
	der, err := v.el.ToDER()
	if err != nil {
		return ""
	}
	return "#" + hex.EncodeToString(der)
}

// ComparisonKey computes the RFC 4518 canonical comparison key for v (using
// CaseIgnoreMatch for supported string types and BinaryMatch otherwise).
//
// PHP equivalent: AttributeValue::comparisonKey().
func (v *AttributeValue) ComparisonKey() (string, error) {
	if se, ok := v.el.(asn1.StringElement); ok && v.el.TypeClass() == asn1.ClassUniversal && IsTranscodeSupported(v.el.Tag()) {
		prep, err := PrepareString(v.el.Tag(), se.Bytes(), true)
		if err != nil {
			return "", err
		}
		return "s:" + prep, nil
	}
	der, err := v.el.ToDER()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrStringPrep, err)
	}
	return "b:" + string(der), nil
}

// AttributeTypeAndValue represents an X.501 AttributeTypeAndValue SEQUENCE.
//
// PHP equivalent: SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue.
type AttributeTypeAndValue struct {
	typ AttributeType
	val *AttributeValue
}

// NewAttributeTypeAndValue constructs an AttributeTypeAndValue.
func NewAttributeTypeAndValue(typ AttributeType, val *AttributeValue) *AttributeTypeAndValue {
	return &AttributeTypeAndValue{typ: typ, val: val}
}

// AttributeTypeAndValueFromASN1 decodes an AttributeTypeAndValue from SEQUENCE.
func AttributeTypeAndValueFromASN1(seq *asn1.Sequence) (*AttributeTypeAndValue, error) {
	if seq == nil || seq.Len() != 2 {
		return nil, fmt.Errorf("%w: AttributeTypeAndValue must have 2 elements", ErrInvalidAttribute)
	}
	el0, _ := seq.At(0)
	oidEl, err := el0.AsObjectIdentifier()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttribute, err)
	}
	el1, _ := seq.At(1)
	at := AttributeType{oid: oidEl.OID()}
	av, err := NewAttributeValue(at.OID(), el1.Element())
	if err != nil {
		return nil, err
	}
	return &AttributeTypeAndValue{typ: at, val: av}, nil
}

// Type returns the attribute type.
func (a *AttributeTypeAndValue) Type() AttributeType { return a.typ }

// Value returns the attribute value.
func (a *AttributeTypeAndValue) Value() *AttributeValue { return a.val }

// ToASN1 encodes a as an ASN.1 SEQUENCE.
func (a *AttributeTypeAndValue) ToASN1() (*asn1.Sequence, error) {
	oidEl, err := a.typ.ToASN1()
	if err != nil {
		return nil, err
	}
	return asn1.NewSequence(oidEl, a.val.Element()), nil
}

// String formats a as `type=value` per RFC 2253.
func (a *AttributeTypeAndValue) String() string {
	return a.typ.Name() + "=" + a.val.RFC2253String()
}

// ComparisonKey returns a canonical comparison key combining OID and value key.
func (a *AttributeTypeAndValue) ComparisonKey() (string, error) {
	vk, err := a.val.ComparisonKey()
	if err != nil {
		return "", err
	}
	return a.typ.OID() + "\x00" + vk, nil
}

// Equals compares two AttributeTypeAndValues using RFC 4518 matching rules.
func (a *AttributeTypeAndValue) Equals(other *AttributeTypeAndValue) (bool, error) {
	if a.typ.OID() != other.typ.OID() {
		return false, nil
	}
	k1, err := a.ComparisonKey()
	if err != nil {
		return false, err
	}
	k2, err := other.ComparisonKey()
	if err != nil {
		return false, err
	}
	return k1 == k2, nil
}

// Attribute represents an X.501 Attribute `{ type AttributeType, values SET OF AttributeValue }`.
//
// PHP equivalent: SpomkyLabs\Pki\X501\ASN1\Attribute.
type Attribute struct {
	typ    AttributeType
	values []*AttributeValue
}

// NewAttribute constructs an Attribute with one or more values.
func NewAttribute(typ AttributeType, values ...*AttributeValue) *Attribute {
	return &Attribute{typ: typ, values: slices.Clone(values)}
}

// AttributeFromASN1 decodes an Attribute from an ASN.1 SEQUENCE.
func AttributeFromASN1(seq *asn1.Sequence) (*Attribute, error) {
	if seq == nil || seq.Len() != 2 {
		return nil, fmt.Errorf("%w: Attribute must have 2 elements", ErrInvalidAttribute)
	}
	el0, _ := seq.At(0)
	oidEl, err := el0.AsObjectIdentifier()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttribute, err)
	}
	el1, _ := seq.At(1)
	set, err := el1.AsSet()
	if err != nil {
		return nil, fmt.Errorf("%w: Attribute values must be a SET: %v", ErrInvalidAttribute, err)
	}
	at := AttributeType{oid: oidEl.OID()}
	vals := make([]*AttributeValue, 0, set.Len())
	for _, item := range set.Elements() {
		av, err := NewAttributeValue(at.OID(), item.Element())
		if err != nil {
			return nil, err
		}
		vals = append(vals, av)
	}
	return &Attribute{typ: at, values: vals}, nil
}

// Type returns the attribute type.
func (a *Attribute) Type() AttributeType { return a.typ }

// Values returns a shallow copy of the attribute values.
func (a *Attribute) Values() []*AttributeValue { return slices.Clone(a.values) }

// First returns the first attribute value.
func (a *Attribute) First() (*AttributeValue, error) {
	if len(a.values) == 0 {
		return nil, ErrNotFound
	}
	return a.values[0], nil
}

// ToASN1 encodes a as `SEQUENCE { OID, SET OF values }` (DER sorted SET OF).
func (a *Attribute) ToASN1() (*asn1.Sequence, error) {
	oidEl, err := a.typ.ToASN1()
	if err != nil {
		return nil, err
	}
	elems := make([]asn1.Element, len(a.values))
	for i, v := range a.values {
		elems[i] = v.Element()
	}
	set, err := asn1.NewSet(elems...).SortedSetOf()
	if err != nil {
		return nil, err
	}
	return asn1.NewSequence(oidEl, set), nil
}

// RDN represents an X.501 RelativeDistinguishedName (non-empty SET OF AttributeTypeAndValue).
//
// PHP equivalent: SpomkyLabs\Pki\X501\ASN1\RDN.
type RDN struct {
	attribs []*AttributeTypeAndValue
}

// NewRDN constructs an RDN from one or more AttributeTypeAndValues.
func NewRDN(attribs ...*AttributeTypeAndValue) (*RDN, error) {
	if len(attribs) == 0 {
		return nil, fmt.Errorf("%w: RDN must have at least one attribute", ErrInvalidDN)
	}
	return &RDN{attribs: slices.Clone(attribs)}, nil
}

// RDNFromASN1 decodes an RDN from an ASN.1 SET.
func RDNFromASN1(set *asn1.Set) (*RDN, error) {
	if set == nil || set.Len() == 0 {
		return nil, fmt.Errorf("%w: RDN must have at least one attribute", ErrInvalidDN)
	}
	attribs := make([]*AttributeTypeAndValue, 0, set.Len())
	for _, el := range set.Elements() {
		seq, err := el.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidDN, err)
		}
		atv, err := AttributeTypeAndValueFromASN1(seq)
		if err != nil {
			return nil, err
		}
		attribs = append(attribs, atv)
	}
	return &RDN{attribs: attribs}, nil
}

// All returns the AttributeTypeAndValues in this RDN.
func (r *RDN) All() []*AttributeTypeAndValue { return slices.Clone(r.attribs) }

// Len returns the number of attributes in this RDN.
func (r *RDN) Len() int { return len(r.attribs) }

// ToASN1 encodes r as a DER-sorted SET OF AttributeTypeAndValue.
func (r *RDN) ToASN1() (*asn1.Set, error) {
	elems := make([]asn1.Element, len(r.attribs))
	for i, a := range r.attribs {
		seq, err := a.ToASN1()
		if err != nil {
			return nil, err
		}
		elems[i] = seq
	}
	return asn1.NewSet(elems...).SortedSetOf()
}

// String formats r in RFC 2253 format (`a=1+b=2`).
func (r *RDN) String() string {
	parts := make([]string, len(r.attribs))
	for i, a := range r.attribs {
		parts[i] = a.String()
	}
	return strings.Join(parts, "+")
}

// Equals compares two RDNs as multisets using RFC 4518 StringPrep comparison
// keys (matching upstream v1.7.0 RDN::equals).
func (r *RDN) Equals(other *RDN) (bool, error) {
	if len(r.attribs) != len(other.attribs) {
		return false, nil
	}
	counts := make(map[string]int, len(r.attribs))
	for _, a := range r.attribs {
		k, err := a.ComparisonKey()
		if err != nil {
			return false, err
		}
		counts[k]++
	}
	for _, b := range other.attribs {
		k, err := b.ComparisonKey()
		if err != nil {
			return false, err
		}
		n, ok := counts[k]
		if !ok || n == 0 {
			return false, nil
		}
		counts[k] = n - 1
	}
	return true, nil
}

// Name represents an X.501 Distinguished Name (SEQUENCE OF RDN).
//
// PHP equivalent: SpomkyLabs\Pki\X501\ASN1\Name.
type Name struct {
	rdns []*RDN
}

// NewName constructs a Name from zero or more RDNs in X.501 order.
func NewName(rdns ...*RDN) *Name {
	return &Name{rdns: slices.Clone(rdns)}
}

// NameFromASN1 decodes a Name from an ASN.1 SEQUENCE.
func NameFromASN1(seq *asn1.Sequence) (*Name, error) {
	if seq == nil {
		return nil, fmt.Errorf("%w: nil Name sequence", ErrInvalidDN)
	}
	rdns := make([]*RDN, 0, seq.Len())
	for _, el := range seq.Elements() {
		set, err := el.AsSet()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidDN, err)
		}
		rdn, err := RDNFromASN1(set)
		if err != nil {
			return nil, err
		}
		rdns = append(rdns, rdn)
	}
	return &Name{rdns: rdns}, nil
}

// NameFromString parses an RFC 2253 / RFC 4514 DN string into an X.501 Name.
//
// PHP equivalent: Name::fromString().
func NameFromString(dn string) (*Name, error) {
	if strings.TrimSpace(dn) == "" {
		return NewName(), nil
	}
	parsed, err := ParseDN(dn)
	if err != nil {
		return nil, err
	}
	rdns := make([]*RDN, 0, len(parsed))
	for _, comp := range parsed {
		atvs := make([]*AttributeTypeAndValue, 0, len(comp))
		for _, pair := range comp {
			at, err := AttributeTypeFromName(pair.Type)
			if err != nil {
				return nil, err
			}
			var av *AttributeValue
			if pair.Element != nil {
				av, err = NewAttributeValue(at.OID(), pair.Element)
			} else {
				av, err = NewStringAttributeValue(at, pair.Value, 0)
			}
			if err != nil {
				return nil, err
			}
			atvs = append(atvs, NewAttributeTypeAndValue(at, av))
		}
		rdn, err := NewRDN(atvs...)
		if err != nil {
			return nil, err
		}
		rdns = append(rdns, rdn)
	}
	return &Name{rdns: rdns}, nil
}

// All returns the RDNs in X.501 order.
func (n *Name) All() []*RDN {
	if n == nil {
		return nil
	}
	return slices.Clone(n.rdns)
}

// Len returns the number of RDNs in n.
func (n *Name) Len() int {
	if n == nil {
		return 0
	}
	return len(n.rdns)
}

// IsEmpty reports whether n has zero RDNs.
func (n *Name) IsEmpty() bool { return n.Len() == 0 }

// ToASN1 encodes n as a SEQUENCE OF RDN.
func (n *Name) ToASN1() (*asn1.Sequence, error) {
	elems := make([]asn1.Element, len(n.rdns))
	for i, r := range n.rdns {
		set, err := r.ToASN1()
		if err != nil {
			return nil, err
		}
		elems[i] = set
	}
	return asn1.NewSequence(elems...), nil
}

// ToDER encodes n as DER bytes.
func (n *Name) ToDER() ([]byte, error) {
	seq, err := n.ToASN1()
	if err != nil {
		return nil, err
	}
	return seq.ToDER()
}

// String formats n in RFC 2253 order (reversing X.501 RDN order).
//
// PHP equivalent: Name::toString().
func (n *Name) String() string {
	if n == nil || len(n.rdns) == 0 {
		return ""
	}
	parts := make([]string, len(n.rdns))
	for i := range n.rdns {
		parts[i] = n.rdns[len(n.rdns)-1-i].String()
	}
	return strings.Join(parts, ",")
}

// AllValuesOf returns all AttributeValues matching the attribute name or OID.
func (n *Name) AllValuesOf(nameOrOID string) []*AttributeValue {
	at, err := AttributeTypeFromName(nameOrOID)
	if err != nil {
		return nil
	}
	var out []*AttributeValue
	for _, r := range n.rdns {
		for _, a := range r.attribs {
			if a.typ.OID() == at.OID() {
				out = append(out, a.val)
			}
		}
	}
	return out
}

// FirstValueOf returns the first AttributeValue matching nameOrOID.
func (n *Name) FirstValueOf(nameOrOID string) (*AttributeValue, error) {
	vals := n.AllValuesOf(nameOrOID)
	if len(vals) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, nameOrOID)
	}
	return vals[0], nil
}

// Equals compares two Names RDN-by-RDN using RFC 4518 matching rules.
//
// PHP equivalent: Name::equals().
func (n *Name) Equals(other *Name) (bool, error) {
	if n == nil || other == nil {
		return n == other, nil
	}
	if len(n.rdns) != len(other.rdns) {
		return false, nil
	}
	for i := range n.rdns {
		eq, err := n.rdns[i].Equals(other.rdns[i])
		if err != nil || !eq {
			return false, err
		}
	}
	return true, nil
}

// HasPrefix reports whether n begins with all RDNs of base (used for RFC 5280
// directoryName NameConstraints matching).
func (n *Name) HasPrefix(base *Name) (bool, error) {
	if base == nil || len(base.rdns) == 0 {
		return true, nil
	}
	if n == nil || len(n.rdns) < len(base.rdns) {
		return false, nil
	}
	for i := range base.rdns {
		eq, err := n.rdns[i].Equals(base.rdns[i])
		if err != nil || !eq {
			return false, err
		}
	}
	return true, nil
}
