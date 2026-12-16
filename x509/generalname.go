// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package x509

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/x501"
)

// RFC 5280 §4.2.1.6 GeneralName context-specific tags.
//
// PHP equivalent: SpomkyLabs\Pki\X509\GeneralName\GeneralName::TAG_*.
const (
	TagOtherName     = 0
	TagRFC822Name    = 1
	TagDNSName       = 2
	TagX400Address   = 3
	TagDirectoryName = 4
	TagEDIPartyName  = 5
	TagURI           = 6
	TagIPAddress     = 7
	TagRegisteredID  = 8
)

// MaxDNSNameLength matches upstream GeneralName::MAX_DNS_NAME_LENGTH.
const MaxDNSNameLength = 255

// GeneralName represents an RFC 5280 GeneralName CHOICE value.
//
// PHP equivalent: SpomkyLabs\Pki\X509\GeneralName\GeneralName and subclasses.
type GeneralName struct {
	tag        int
	strVal     string     // RFC822Name, DNSName, URI, RegisteredID
	dn         *x501.Name // DirectoryName
	ip         netip.Addr // IPAddress
	mask       []byte     // IPAddress optional mask (4 or 16 bytes)
	otherOID   string     // OtherName type-id
	otherValue asn1.Element
	rawSeq     *asn1.Sequence // X400Address, EDIPartyName
}

// NewDNSName creates a dNSName [2] GeneralName.
func NewDNSName(dns string) (*GeneralName, error) {
	if len(dns) > MaxDNSNameLength {
		return nil, fmt.Errorf("%w: DNS name exceeds %d octets", ErrInvalidGeneralName, MaxDNSNameLength)
	}
	if err := assertNoControlChars(dns); err != nil {
		return nil, err
	}
	if _, err := asn1.NewIA5String(dns); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
	}
	return &GeneralName{tag: TagDNSName, strVal: dns}, nil
}

// NewRFC822Name creates an rfc822Name [1] GeneralName.
func NewRFC822Name(email string) (*GeneralName, error) {
	if err := assertNoControlChars(email); err != nil {
		return nil, err
	}
	if _, err := asn1.NewIA5String(email); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
	}
	return &GeneralName{tag: TagRFC822Name, strVal: email}, nil
}

// NewURI creates a uniformResourceIdentifier [6] GeneralName.
func NewURI(uri string) (*GeneralName, error) {
	if err := assertNoControlChars(uri); err != nil {
		return nil, err
	}
	if _, err := asn1.NewIA5String(uri); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
	}
	return &GeneralName{tag: TagURI, strVal: uri}, nil
}

// NewDirectoryName creates a directoryName [4] GeneralName.
func NewDirectoryName(dn *x501.Name) (*GeneralName, error) {
	if dn == nil {
		return nil, fmt.Errorf("%w: nil DirectoryName", ErrInvalidGeneralName)
	}
	return &GeneralName{tag: TagDirectoryName, dn: dn}, nil
}

// NewRegisteredID creates a registeredID [8] GeneralName.
func NewRegisteredID(oid string) (*GeneralName, error) {
	if _, err := asn1.NewObjectIdentifier(oid); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
	}
	return &GeneralName{tag: TagRegisteredID, strVal: oid}, nil
}

// NewOtherName creates an otherName [0] GeneralName.
func NewOtherName(oid string, value asn1.Element) (*GeneralName, error) {
	if _, err := asn1.NewObjectIdentifier(oid); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
	}
	if value == nil {
		return nil, fmt.Errorf("%w: nil otherName value", ErrInvalidGeneralName)
	}
	return &GeneralName{tag: TagOtherName, otherOID: oid, otherValue: value}, nil
}

// NewIPAddress creates an iPAddress [7] GeneralName from an IP address and
// optional subnet mask bytes (4 bytes for IPv4, 16 bytes for IPv6).
func NewIPAddress(ip netip.Addr, mask []byte) (*GeneralName, error) {
	if !ip.IsValid() {
		return nil, fmt.Errorf("%w: invalid IP address", ErrInvalidGeneralName)
	}
	ip = ip.Unmap()
	wantLen := 16
	if ip.Is4() {
		wantLen = 4
	}
	if len(mask) != 0 && len(mask) != wantLen {
		return nil, fmt.Errorf("%w: mask length %d does not match IP length %d", ErrInvalidGeneralName, len(mask), wantLen)
	}
	return &GeneralName{tag: TagIPAddress, ip: ip, mask: bytes.Clone(mask)}, nil
}

// NewIPAddressFromOctets decodes an iPAddress [7] from 4, 8, 16, or 32 octets.
func NewIPAddressFromOctets(octets []byte) (*GeneralName, error) {
	switch len(octets) {
	case 4:
		ip, ok := netip.AddrFromSlice(octets)
		if !ok {
			return nil, fmt.Errorf("%w: invalid IPv4 octets", ErrInvalidGeneralName)
		}
		return &GeneralName{tag: TagIPAddress, ip: ip}, nil
	case 8:
		ip, ok := netip.AddrFromSlice(octets[:4])
		if !ok {
			return nil, fmt.Errorf("%w: invalid IPv4 octets", ErrInvalidGeneralName)
		}
		return &GeneralName{tag: TagIPAddress, ip: ip, mask: bytes.Clone(octets[4:8])}, nil
	case 16:
		ip, ok := netip.AddrFromSlice(octets)
		if !ok {
			return nil, fmt.Errorf("%w: invalid IPv6 octets", ErrInvalidGeneralName)
		}
		return &GeneralName{tag: TagIPAddress, ip: ip}, nil
	case 32:
		ip, ok := netip.AddrFromSlice(octets[:16])
		if !ok {
			return nil, fmt.Errorf("%w: invalid IPv6 octets", ErrInvalidGeneralName)
		}
		return &GeneralName{tag: TagIPAddress, ip: ip, mask: bytes.Clone(octets[16:32])}, nil
	default:
		return nil, fmt.Errorf("%w: invalid IPAddress octet length %d", ErrInvalidGeneralName, len(octets))
	}
}

// GeneralNameFromASN1 decodes a GeneralName from a context-specific tagged element.
//
// PHP equivalent: GeneralName::fromASN1().
func GeneralNameFromASN1(te asn1.TaggedElement) (*GeneralName, error) {
	if te == nil || te.TypeClass() != asn1.ClassContextSpecific {
		return nil, fmt.Errorf("%w: GeneralName must be context-specific tagged", ErrInvalidGeneralName)
	}
	switch te.Tag() {
	case TagOtherName:
		imp, err := te.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		seq, err := imp.AsSequence()
		if err != nil || seq.Len() != 2 {
			return nil, fmt.Errorf("%w: OtherName must have 2 elements", ErrInvalidGeneralName)
		}
		el0, _ := seq.At(0)
		oidEl, err := el0.AsObjectIdentifier()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		el1, _ := seq.At(1)
		t0, err := el1.AsTagged(0)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		val, err := t0.Explicit()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return NewOtherName(oidEl.OID(), val.Element())
	case TagRFC822Name:
		imp, err := te.Implicit(asn1.TagIA5String)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		s, err := imp.AsPrimitiveString(asn1.TagIA5String)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return NewRFC822Name(s.String())
	case TagDNSName:
		imp, err := te.Implicit(asn1.TagIA5String)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		s, err := imp.AsPrimitiveString(asn1.TagIA5String)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return NewDNSName(s.String())
	case TagX400Address:
		imp, err := te.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		seq, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return &GeneralName{tag: TagX400Address, rawSeq: seq}, nil
	case TagDirectoryName:
		// DirectoryName is EXPLICITLY tagged because Name is a CHOICE in X.501.
		exp, err := te.Explicit()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		seq, err := exp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		dn, err := x501.NameFromASN1(seq)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return NewDirectoryName(dn)
	case TagEDIPartyName:
		imp, err := te.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		seq, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return &GeneralName{tag: TagEDIPartyName, rawSeq: seq}, nil
	case TagURI:
		imp, err := te.Implicit(asn1.TagIA5String)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		s, err := imp.AsPrimitiveString(asn1.TagIA5String)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return NewURI(s.String())
	case TagIPAddress:
		imp, err := te.Implicit(asn1.TagOctetString)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		os, err := imp.AsOctetString()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return NewIPAddressFromOctets(os.Bytes())
	case TagRegisteredID:
		imp, err := te.Implicit(asn1.TagObjectIdentifier)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		oid, err := imp.AsObjectIdentifier()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		return NewRegisteredID(oid.OID())
	default:
		return nil, fmt.Errorf("%w: unsupported GeneralName tag %d", ErrInvalidGeneralName, te.Tag())
	}
}

// Tag returns the GeneralName CHOICE tag (0..8).
func (g *GeneralName) Tag() int { return g.tag }

// Value returns the string representation for string-based GeneralName variants
// (DNSName, RFC822Name, URI, RegisteredID), DN string for DirectoryName, or IP string.
func (g *GeneralName) String() string {
	switch g.tag {
	case TagRFC822Name, TagDNSName, TagURI, TagRegisteredID:
		return g.strVal
	case TagDirectoryName:
		if g.dn == nil {
			return ""
		}
		return g.dn.String()
	case TagIPAddress:
		if len(g.mask) > 0 {
			mAddr, _ := netip.AddrFromSlice(g.mask)
			return g.ip.String() + "/" + mAddr.String()
		}
		return g.ip.String()
	case TagOtherName:
		return g.otherOID
	default:
		return ""
	}
}

// DirectoryName returns the X.501 Name for TagDirectoryName.
func (g *GeneralName) DirectoryName() *x501.Name { return g.dn }

// IP returns the IP address for TagIPAddress.
func (g *GeneralName) IP() netip.Addr { return g.ip }

// Mask returns a copy of the subnet mask bytes for TagIPAddress (empty if absent).
func (g *GeneralName) Mask() []byte { return bytes.Clone(g.mask) }

// OtherNameOID returns the type-id OID for TagOtherName.
func (g *GeneralName) OtherNameOID() string { return g.otherOID }

// OtherNameValue returns the value element for TagOtherName.
func (g *GeneralName) OtherNameValue() asn1.Element { return g.otherValue }

// IPOctets returns the 4, 8, 16, or 32 byte DER octets for TagIPAddress.
func (g *GeneralName) IPOctets() []byte {
	if g.tag != TagIPAddress || !g.ip.IsValid() {
		return nil
	}
	b := g.ip.AsSlice()
	out := make([]byte, 0, len(b)+len(g.mask))
	out = append(out, b...)
	out = append(out, g.mask...)
	return out
}

// ToASN1 encodes g as a tagged ASN.1 element.
func (g *GeneralName) ToASN1() (asn1.Element, error) {
	switch g.tag {
	case TagOtherName:
		oidEl, err := asn1.NewObjectIdentifier(g.otherOID)
		if err != nil {
			return nil, err
		}
		seq := asn1.NewSequence(oidEl, asn1.NewExplicitlyTagged(0, g.otherValue))
		return asn1.NewImplicitlyTagged(TagOtherName, seq), nil
	case TagRFC822Name, TagDNSName, TagURI:
		s, err := asn1.NewIA5String(g.strVal)
		if err != nil {
			return nil, err
		}
		return asn1.NewImplicitlyTagged(g.tag, s), nil
	case TagX400Address:
		return asn1.NewImplicitlyTagged(TagX400Address, g.rawSeq), nil
	case TagDirectoryName:
		seq, err := g.dn.ToASN1()
		if err != nil {
			return nil, err
		}
		return asn1.NewExplicitlyTagged(TagDirectoryName, seq), nil
	case TagEDIPartyName:
		return asn1.NewImplicitlyTagged(TagEDIPartyName, g.rawSeq), nil
	case TagIPAddress:
		return asn1.NewImplicitlyTagged(TagIPAddress, asn1.NewOctetString(g.IPOctets())), nil
	case TagRegisteredID:
		oidEl, err := asn1.NewObjectIdentifier(g.strVal)
		if err != nil {
			return nil, err
		}
		return asn1.NewImplicitlyTagged(TagRegisteredID, oidEl), nil
	default:
		return nil, fmt.Errorf("%w: unsupported tag %d", ErrInvalidGeneralName, g.tag)
	}
}

// GeneralNames represents a non-empty RFC 5280 GeneralNames SEQUENCE OF GeneralName.
//
// PHP equivalent: SpomkyLabs\Pki\X509\GeneralName\GeneralNames.
type GeneralNames struct {
	names []*GeneralName
}

// NewGeneralNames constructs a GeneralNames collection.
func NewGeneralNames(names ...*GeneralName) *GeneralNames {
	out := make([]*GeneralName, 0, len(names))
	for _, n := range names {
		if n != nil {
			out = append(out, n)
		}
	}
	return &GeneralNames{names: out}
}

// GeneralNamesFromASN1 decodes a non-empty GeneralNames SEQUENCE.
func GeneralNamesFromASN1(seq *asn1.Sequence) (*GeneralNames, error) {
	if seq == nil || seq.Len() == 0 {
		return nil, fmt.Errorf("%w: GeneralNames must have at least one name", ErrInvalidGeneralName)
	}
	names := make([]*GeneralName, 0, seq.Len())
	for _, el := range seq.Elements() {
		te, err := el.AsTagged()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGeneralName, err)
		}
		gn, err := GeneralNameFromASN1(te)
		if err != nil {
			return nil, err
		}
		names = append(names, gn)
	}
	return &GeneralNames{names: names}, nil
}

// All returns a shallow copy of all GeneralName entries.
func (g *GeneralNames) All() []*GeneralName {
	if g == nil {
		return nil
	}
	return slices.Clone(g.names)
}

// Len returns the number of entries.
func (g *GeneralNames) Len() int {
	if g == nil {
		return 0
	}
	return len(g.names)
}

// AllOf returns all entries carrying tag.
func (g *GeneralNames) AllOf(tag int) []*GeneralName {
	if g == nil {
		return nil
	}
	var out []*GeneralName
	for _, n := range g.names {
		if n.tag == tag {
			out = append(out, n)
		}
	}
	return out
}

// Has reports whether at least one entry carries tag.
func (g *GeneralNames) Has(tag int) bool {
	return len(g.AllOf(tag)) > 0
}

// FirstOf returns the first entry carrying tag.
func (g *GeneralNames) FirstOf(tag int) (*GeneralName, error) {
	all := g.AllOf(tag)
	if len(all) == 0 {
		return nil, fmt.Errorf("%w: GeneralName tag %d", ErrNotFound, tag)
	}
	return all[0], nil
}

// ToASN1 encodes g as a non-empty SEQUENCE OF GeneralName.
func (g *GeneralNames) ToASN1() (*asn1.Sequence, error) {
	if g == nil || len(g.names) == 0 {
		return nil, fmt.Errorf("%w: GeneralNames must have at least one name", ErrInvalidGeneralName)
	}
	elems := make([]asn1.Element, len(g.names))
	for i, n := range g.names {
		el, err := n.ToASN1()
		if err != nil {
			return nil, err
		}
		elems[i] = el
	}
	return asn1.NewSequence(elems...), nil
}

func assertNoControlChars(s string) error {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x1F || s[i] == 0x7F {
			return fmt.Errorf("%w: control character 0x%02x not allowed", ErrInvalidGeneralName, s[i])
		}
	}
	return nil
}
