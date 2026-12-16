// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

// Package asn1 implements ITU-T X.690 ASN.1 Distinguished Encoding Rules (DER)
// encoding and decoding with security bounds for untrusted input.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1.
package asn1

import (
	"errors"
	"fmt"
)

// Class represents an ASN.1 identifier class (bits 8 and 7 of the first octet).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Component\Identifier::CLASS_*.
type Class uint8

// ASN.1 tag classes.
const (
	ClassUniversal       Class = 0b00
	ClassApplication     Class = 0b01
	ClassContextSpecific Class = 0b10
	ClassPrivate         Class = 0b11
)

// String returns the canonical human-readable name for c.
//
// PHP equivalent: Identifier::classToName().
func (c Class) String() string {
	switch c {
	case ClassUniversal:
		return "UNIVERSAL"
	case ClassApplication:
		return "APPLICATION"
	case ClassContextSpecific:
		return "CONTEXT SPECIFIC"
	case ClassPrivate:
		return "PRIVATE"
	default:
		return fmt.Sprintf("CLASS %d", uint8(c))
	}
}

// Universal type tag constants and pseudotypes.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Element::TYPE_*.
const (
	TagEOC              = 0x00
	TagBoolean          = 0x01
	TagInteger          = 0x02
	TagBitString        = 0x03
	TagOctetString      = 0x04
	TagNull             = 0x05
	TagObjectIdentifier = 0x06
	TagObjectDescriptor = 0x07
	TagExternal         = 0x08
	TagReal             = 0x09
	TagEnumerated       = 0x0A
	TagEmbeddedPDV      = 0x0B
	TagUTF8String       = 0x0C
	TagRelativeOID      = 0x0D
	TagSequence         = 0x10
	TagSet              = 0x11
	TagNumericString    = 0x12
	TagPrintableString  = 0x13
	TagT61String        = 0x14
	TagVideotexString   = 0x15
	TagIA5String        = 0x16
	TagUTCTime          = 0x17
	TagGeneralizedTime  = 0x18
	TagGraphicString    = 0x19
	TagVisibleString    = 0x1A
	TagGeneralString    = 0x1B
	TagUniversalString  = 0x1C
	TagCharacterString  = 0x1D
	TagBMPString        = 0x1E

	// Pseudotypes for expectation matching.
	TagAnyString         = -1
	TagAnyTime           = -2
	TagConstructedString = -3
)

// Security defaults for untrusted DER decoding.
const (
	// DefaultMaxNestingDepth matches PHP Element::DEFAULT_MAX_NESTING_DEPTH.
	DefaultMaxNestingDepth = 64
	// DefaultMaxElements bounds the total decoded ASN.1 elements per decode call.
	DefaultMaxElements = 65536
	// DefaultMaxLength bounds the maximum input size accepted by a decode call.
	DefaultMaxLength = 16 * 1024 * 1024 // 16 MiB
	// MaxBase128Octets matches PHP Identifier/ObjectIdentifier::MAX_BASE128_OCTETS.
	MaxBase128Octets = 9
)

// Sentinel errors returned by ASN.1 decoding and type checking.
var (
	ErrDecode         = errors.New("asn1: decode error")
	ErrUnexpectedType = errors.New("asn1: unexpected type")
	ErrDepthLimit     = errors.New("asn1: maximum nesting depth exceeded")
	ErrElementLimit   = errors.New("asn1: maximum element count exceeded")
	ErrLengthLimit    = errors.New("asn1: maximum length exceeded")
	ErrOutOfBounds    = errors.New("asn1: index out of bounds")
	ErrInvalidValue   = errors.New("asn1: invalid value")
)

// Limits bounds nesting depth, total element count, and byte length while
// decoding untrusted DER input. Zero fields use their package defaults.
type Limits struct {
	MaxNestingDepth int
	MaxElements     int
	MaxLength       int
}

// DefaultLimits returns conservative decoding bounds suitable for untrusted input.
func DefaultLimits() Limits {
	return Limits{
		MaxNestingDepth: DefaultMaxNestingDepth,
		MaxElements:     DefaultMaxElements,
		MaxLength:       DefaultMaxLength,
	}
}

func (l Limits) normalized() Limits {
	if l.MaxNestingDepth <= 0 {
		l.MaxNestingDepth = DefaultMaxNestingDepth
	}
	if l.MaxElements <= 0 {
		l.MaxElements = DefaultMaxElements
	}
	if l.MaxLength <= 0 {
		l.MaxLength = DefaultMaxLength
	}
	return l
}

// decodeState tracks nesting depth and total decoded elements during a decode call.
type decodeState struct {
	limits   Limits
	depth    int
	elements int
}

func newDecodeState(limits Limits) *decodeState {
	return &decodeState{limits: limits.normalized()}
}

func (s *decodeState) enter() error {
	s.depth++
	if s.depth > s.limits.MaxNestingDepth {
		return fmt.Errorf("%w: %d", ErrDepthLimit, s.limits.MaxNestingDepth)
	}
	s.elements++
	if s.elements > s.limits.MaxElements {
		return fmt.Errorf("%w: %d", ErrElementLimit, s.limits.MaxElements)
	}
	return nil
}

func (s *decodeState) leave() {
	s.depth--
}

// Element is implemented by every ASN.1 value in this package.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Element / Feature\ElementBase.
type Element interface {
	TypeClass() Class
	Tag() int
	IsConstructed() bool
	HasIndefiniteLength() bool
	ToDER() ([]byte, error)
	contentDER() ([]byte, error)
	Unspecified() Unspecified
}

// StringElement is implemented by primitive and constructed ASN.1 string types.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\StringType.
type StringElement interface {
	Element
	String() string
	Bytes() []byte
}

// TaggedElement is implemented by context-specific, application, and private
// tagged elements (decoded or constructed).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\TaggedType.
type TaggedElement interface {
	Element
	Explicit() (Unspecified, error)
	Implicit(tag int, class ...Class) (Unspecified, error)
}

// TagName returns the canonical human-readable name for a universal tag.
//
// PHP equivalent: Element::tagToName().
func TagName(tag int) string {
	switch tag {
	case TagEOC:
		return "EOC"
	case TagBoolean:
		return "BOOLEAN"
	case TagInteger:
		return "INTEGER"
	case TagBitString:
		return "BIT STRING"
	case TagOctetString:
		return "OCTET STRING"
	case TagNull:
		return "NULL"
	case TagObjectIdentifier:
		return "OBJECT IDENTIFIER"
	case TagObjectDescriptor:
		return "ObjectDescriptor"
	case TagExternal:
		return "EXTERNAL"
	case TagReal:
		return "REAL"
	case TagEnumerated:
		return "ENUMERATED"
	case TagEmbeddedPDV:
		return "EMBEDDED PDV"
	case TagUTF8String:
		return "UTF8String"
	case TagRelativeOID:
		return "RELATIVE-OID"
	case TagSequence:
		return "SEQUENCE"
	case TagSet:
		return "SET"
	case TagNumericString:
		return "NumericString"
	case TagPrintableString:
		return "PrintableString"
	case TagT61String:
		return "T61String"
	case TagVideotexString:
		return "VideotexString"
	case TagIA5String:
		return "IA5String"
	case TagUTCTime:
		return "UTCTime"
	case TagGeneralizedTime:
		return "GeneralizedTime"
	case TagGraphicString:
		return "GraphicString"
	case TagVisibleString:
		return "VisibleString"
	case TagGeneralString:
		return "GeneralString"
	case TagUniversalString:
		return "UniversalString"
	case TagCharacterString:
		return "CHARACTER STRING"
	case TagBMPString:
		return "BMPString"
	case TagAnyString:
		return "Any String"
	case TagAnyTime:
		return "Any Time"
	case TagConstructedString:
		return "Constructed String"
	default:
		return fmt.Sprintf("TAG %d", tag)
	}
}

func encodeElementDER(e Element) ([]byte, error) {
	id := NewIdentifier(e.TypeClass(), e.IsConstructed(), uint64(e.Tag()))
	idBytes := id.ToDER()
	content, err := e.contentDER()
	if err != nil {
		return nil, err
	}
	if e.HasIndefiniteLength() {
		out := make([]byte, 0, len(idBytes)+1+len(content)+2)
		out = append(out, idBytes...)
		out = append(out, 0x80)
		out = append(out, content...)
		out = append(out, 0x00, 0x00)
		return out, nil
	}
	lenBytes, err := NewLength(uint64(len(content)), false).ToDER()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(idBytes)+len(lenBytes)+len(content))
	out = append(out, idBytes...)
	out = append(out, lenBytes...)
	out = append(out, content...)
	return out, nil
}

// FromDER decodes an ASN.1 element starting at offset 0 of data using [DefaultLimits].
// It returns the decoded element wrapped in [Unspecified] and the next unread offset.
//
// PHP equivalent: Element::fromDER().
func FromDER(data []byte) (Unspecified, int, error) {
	return FromDERAt(data, 0, DefaultLimits())
}

// FromDERExact decodes a single ASN.1 element that must consume all of data.
func FromDERExact(data []byte) (Unspecified, error) {
	return FromDERExactWithLimits(data, DefaultLimits())
}

// FromDERExactWithLimits decodes a single ASN.1 element within limits and
// rejects trailing bytes.
func FromDERExactWithLimits(data []byte, limits Limits) (Unspecified, error) {
	u, next, err := FromDERAt(data, 0, limits)
	if err != nil {
		return Unspecified{}, err
	}
	if next != len(data) {
		return Unspecified{}, fmt.Errorf("%w: %d trailing bytes", ErrDecode, len(data)-next)
	}
	return u, nil
}

// FromDERAt decodes an ASN.1 element starting at offset within limits.
func FromDERAt(data []byte, offset int, limits Limits) (Unspecified, int, error) {
	lim := limits.normalized()
	if len(data) > lim.MaxLength {
		return Unspecified{}, offset, fmt.Errorf("%w: %d > %d", ErrLengthLimit, len(data), lim.MaxLength)
	}
	if offset < 0 || offset >= len(data) {
		return Unspecified{}, offset, fmt.Errorf("%w: invalid offset %d", ErrDecode, offset)
	}
	st := newDecodeState(lim)
	el, next, err := decodeElement(data, offset, st)
	if err != nil {
		return Unspecified{}, offset, err
	}
	return Unspecified{el: el}, next, nil
}

func decodeElement(data []byte, offset int, st *decodeState) (Element, int, error) {
	if err := st.enter(); err != nil {
		return nil, offset, err
	}
	defer st.leave()

	id, idx, err := IdentifierFromDER(data, offset)
	if err != nil {
		return nil, offset, err
	}
	return decodeElementWithIdentifier(id, data, idx, st)
}

func decodeElementWithIdentifier(id Identifier, data []byte, idx int, st *decodeState) (Element, int, error) {
	switch id.Class() {
	case ClassUniversal:
		tag, err := id.IntTag()
		if err != nil {
			return nil, idx, err
		}
		if id.IsConstructed() {
			if isPrimitiveOnlyUniversalTag(tag) {
				return nil, idx, fmt.Errorf("%w: %s must be encoded as a primitive type", ErrDecode, TagName(tag))
			}
			if isUniversalStringTag(tag) {
				return decodeConstructedString(id, tag, data, idx, st)
			}
		}
		return decodeUniversal(id, tag, data, idx, st)
	case ClassContextSpecific, ClassApplication, ClassPrivate:
		return decodeDERTagged(id, data, idx, st)
	default:
		return nil, idx, fmt.Errorf("%w: unsupported class %s", ErrDecode, id.Class())
	}
}

func isPrimitiveOnlyUniversalTag(tag int) bool {
	switch tag {
	case TagBoolean, TagInteger, TagObjectIdentifier, TagReal, TagEnumerated, TagRelativeOID:
		return true
	default:
		return false
	}
}

func isUniversalStringTag(tag int) bool {
	switch tag {
	case TagBitString, TagOctetString, TagObjectDescriptor, TagUTF8String,
		TagNumericString, TagPrintableString, TagT61String, TagVideotexString,
		TagIA5String, TagGraphicString, TagVisibleString, TagGeneralString,
		TagUniversalString, TagCharacterString, TagBMPString:
		return true
	default:
		return false
	}
}

func decodeUniversal(id Identifier, tag int, data []byte, idx int, st *decodeState) (Element, int, error) {
	switch tag {
	case TagEOC:
		return decodeEOC(id, data, idx)
	case TagBoolean:
		return decodeBoolean(data, idx)
	case TagInteger:
		return decodeInteger(data, idx, TagInteger)
	case TagBitString:
		return decodeBitString(data, idx)
	case TagOctetString:
		return decodeOctetString(data, idx)
	case TagNull:
		return decodeNull(id, data, idx)
	case TagObjectIdentifier:
		return decodeObjectIdentifier(data, idx)
	case TagObjectDescriptor:
		return decodePrimitiveString(TagObjectDescriptor, data, idx)
	case TagReal:
		return decodeReal(data, idx)
	case TagEnumerated:
		return decodeInteger(data, idx, TagEnumerated)
	case TagUTF8String:
		return decodePrimitiveString(TagUTF8String, data, idx)
	case TagRelativeOID:
		return decodeRelativeOID(data, idx)
	case TagSequence:
		return decodeSequence(id, data, idx, st)
	case TagSet:
		return decodeSet(id, data, idx, st)
	case TagNumericString:
		return decodePrimitiveString(TagNumericString, data, idx)
	case TagPrintableString:
		return decodePrimitiveString(TagPrintableString, data, idx)
	case TagT61String:
		return decodePrimitiveString(TagT61String, data, idx)
	case TagVideotexString:
		return decodePrimitiveString(TagVideotexString, data, idx)
	case TagIA5String:
		return decodePrimitiveString(TagIA5String, data, idx)
	case TagUTCTime:
		return decodeUTCTime(data, idx)
	case TagGeneralizedTime:
		return decodeGeneralizedTime(data, idx)
	case TagGraphicString:
		return decodePrimitiveString(TagGraphicString, data, idx)
	case TagVisibleString:
		return decodePrimitiveString(TagVisibleString, data, idx)
	case TagGeneralString:
		return decodePrimitiveString(TagGeneralString, data, idx)
	case TagUniversalString:
		return decodePrimitiveString(TagUniversalString, data, idx)
	case TagCharacterString:
		return decodePrimitiveString(TagCharacterString, data, idx)
	case TagBMPString:
		return decodePrimitiveString(TagBMPString, data, idx)
	default:
		return nil, idx, fmt.Errorf("%w: universal tag %d not implemented", ErrDecode, tag)
	}
}
