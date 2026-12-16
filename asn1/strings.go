// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package asn1

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf8"
)

// PrimitiveString represents any ASN.1 primitive character string type
// (UTF8String, PrintableString, IA5String, NumericString, VisibleString,
// BMPString, UniversalString, T61String, VideotexString, GraphicString,
// GeneralString, CharacterString, ObjectDescriptor).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\PrimitiveString and subclasses.
type PrimitiveString struct {
	tag  int
	data []byte
}

// NewString creates a validated primitive string of the given universal string tag.
func NewString(tag int, value string) (*PrimitiveString, error) {
	return NewStringBytes(tag, []byte(value))
}

// NewStringBytes creates a validated primitive string from raw octets.
func NewStringBytes(tag int, raw []byte) (*PrimitiveString, error) {
	if !validatePrimitiveString(tag, raw) {
		return nil, fmt.Errorf("%w: invalid %s value", ErrInvalidValue, TagName(tag))
	}
	return &PrimitiveString{
		tag:  tag,
		data: bytes.Clone(raw),
	}, nil
}

// NewUTF8String creates a validated UTF8String.
func NewUTF8String(s string) (*PrimitiveString, error) { return NewString(TagUTF8String, s) }

// NewPrintableString creates a validated PrintableString.
func NewPrintableString(s string) (*PrimitiveString, error) { return NewString(TagPrintableString, s) }

// NewIA5String creates a validated IA5String.
func NewIA5String(s string) (*PrimitiveString, error) { return NewString(TagIA5String, s) }

// NewNumericString creates a validated NumericString.
func NewNumericString(s string) (*PrimitiveString, error) { return NewString(TagNumericString, s) }

// NewVisibleString creates a validated VisibleString.
func NewVisibleString(s string) (*PrimitiveString, error) { return NewString(TagVisibleString, s) }

// NewT61String creates a T61String.
func NewT61String(s string) *PrimitiveString {
	return &PrimitiveString{tag: TagT61String, data: []byte(s)}
}

// NewBMPString creates a validated BMPString from UCS-2 big-endian bytes.
func NewBMPString(raw []byte) (*PrimitiveString, error) { return NewStringBytes(TagBMPString, raw) }

// NewUniversalString creates a validated UniversalString from UCS-4 big-endian bytes.
func NewUniversalString(raw []byte) (*PrimitiveString, error) {
	return NewStringBytes(TagUniversalString, raw)
}

// TypeClass returns ClassUniversal.
func (s *PrimitiveString) TypeClass() Class { return ClassUniversal }

// Tag returns the universal string tag.
func (s *PrimitiveString) Tag() int { return s.tag }

// IsConstructed returns false.
func (s *PrimitiveString) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (s *PrimitiveString) HasIndefiniteLength() bool { return false }

// String returns the string octets as a Go string.
func (s *PrimitiveString) String() string { return string(s.data) }

// Bytes returns a copy of the string octets.
func (s *PrimitiveString) Bytes() []byte { return bytes.Clone(s.data) }

func (s *PrimitiveString) contentDER() ([]byte, error) { return bytes.Clone(s.data), nil }

// ToDER encodes s as DER.
func (s *PrimitiveString) ToDER() ([]byte, error) { return encodeElementDER(s) }

// Unspecified wraps s in an Unspecified value.
func (s *PrimitiveString) Unspecified() Unspecified { return Unspecified{el: s} }

func decodePrimitiveString(tag int, data []byte, idx int) (*PrimitiveString, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	raw := data[next : next+n]
	if !validatePrimitiveString(tag, raw) {
		return nil, idx, fmt.Errorf("%w: invalid %s content", ErrDecode, TagName(tag))
	}
	return &PrimitiveString{tag: tag, data: bytes.Clone(raw)}, next + n, nil
}

func validatePrimitiveString(tag int, raw []byte) bool {
	switch tag {
	case TagUTF8String:
		return utf8.Valid(raw)
	case TagIA5String:
		for _, b := range raw {
			if b > 0x7F {
				return false
			}
		}
		return true
	case TagVisibleString:
		for _, b := range raw {
			if b < 0x20 || b > 0x7E {
				return false
			}
		}
		return true
	case TagNumericString:
		for _, b := range raw {
			if (b < '0' || b > '9') && b != ' ' {
				return false
			}
		}
		return true
	case TagPrintableString:
		for _, b := range raw {
			if !isPrintableChar(b) {
				return false
			}
		}
		return true
	case TagBMPString:
		if len(raw)%2 != 0 {
			return false
		}
		for i := 0; i < len(raw); i += 2 {
			u := binary.BigEndian.Uint16(raw[i : i+2])
			if u >= 0xD800 && u <= 0xDFFF {
				return false
			}
		}
		return true
	case TagUniversalString:
		if len(raw)%4 != 0 {
			return false
		}
		for i := 0; i < len(raw); i += 4 {
			u := binary.BigEndian.Uint32(raw[i : i+4])
			if u > 0x10FFFF || (u >= 0xD800 && u <= 0xDFFF) {
				return false
			}
		}
		return true
	case TagT61String, TagVideotexString, TagGraphicString, TagGeneralString, TagCharacterString, TagObjectDescriptor:
		return true
	default:
		return false
	}
}

func isPrintableChar(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case ' ', '\'', '(', ')', '+', ',', '-', '.', '/', ':', '=', '?':
		return true
	default:
		return false
	}
}

// ConstructedString represents a BER constructed string consisting of segments
// carrying the same universal string tag.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Constructed\ConstructedString.
type ConstructedString struct {
	tag        int
	elements   []StringElement
	indefinite bool
}

// NewConstructedString creates a ConstructedString from one or more segments
// sharing the same universal string tag.
func NewConstructedString(tag int, elements ...StringElement) (*ConstructedString, error) {
	out := make([]StringElement, 0, len(elements))
	for _, el := range elements {
		if el == nil {
			continue
		}
		if el.Tag() != tag {
			return nil, fmt.Errorf("%w: constructed string tag %d cannot contain tag %d", ErrInvalidValue, tag, el.Tag())
		}
		out = append(out, el)
	}
	return &ConstructedString{tag: tag, elements: out}, nil
}

// TypeClass returns ClassUniversal.
func (c *ConstructedString) TypeClass() Class { return ClassUniversal }

// Tag returns the string type tag.
func (c *ConstructedString) Tag() int { return c.tag }

// IsConstructed returns true.
func (c *ConstructedString) IsConstructed() bool { return true }

// HasIndefiniteLength reports whether c uses indefinite-length BER encoding.
func (c *ConstructedString) HasIndefiniteLength() bool { return c.indefinite }

// WithIndefiniteLength returns a copy with indefinite-length encoding toggled.
func (c *ConstructedString) WithIndefiniteLength(indefinite bool) *ConstructedString {
	cp := *c
	cp.indefinite = indefinite
	return &cp
}

// Elements returns the constituent string segments.
func (c *ConstructedString) Elements() []StringElement {
	out := make([]StringElement, len(c.elements))
	copy(out, c.elements)
	return out
}

// Strings returns each segment as a Go string.
func (c *ConstructedString) Strings() []string {
	out := make([]string, len(c.elements))
	for i, el := range c.elements {
		out[i] = el.String()
	}
	return out
}

// String returns the concatenation of all segments.
func (c *ConstructedString) String() string {
	var b strings.Builder
	for _, el := range c.elements {
		b.WriteString(el.String())
	}
	return b.String()
}

// Bytes returns the concatenated bytes of all segments.
func (c *ConstructedString) Bytes() []byte {
	var buf bytes.Buffer
	for _, el := range c.elements {
		buf.Write(el.Bytes())
	}
	return buf.Bytes()
}

func (c *ConstructedString) contentDER() ([]byte, error) {
	var buf bytes.Buffer
	for _, el := range c.elements {
		der, err := el.ToDER()
		if err != nil {
			return nil, err
		}
		buf.Write(der)
	}
	return buf.Bytes(), nil
}

// ToDER encodes c as DER/BER.
func (c *ConstructedString) ToDER() ([]byte, error) { return encodeElementDER(c) }

// Unspecified wraps c in an Unspecified value.
func (c *ConstructedString) Unspecified() Unspecified { return Unspecified{el: c} }

func decodeConstructedString(id Identifier, tag int, data []byte, idx int, st *decodeState) (*ConstructedString, int, error) {
	if !id.IsConstructed() {
		return nil, idx, fmt.Errorf("%w: constructed string must have constructed bit set", ErrDecode)
	}
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	var segments []StringElement
	if l.IsIndefinite() {
		for {
			if next >= len(data) {
				return nil, idx, fmt.Errorf("%w: unexpected end of data in indefinite constructed string", ErrDecode)
			}
			el, after, err := decodeElement(data, next, st)
			if err != nil {
				return nil, idx, err
			}
			next = after
			if _, ok := el.(*EOC); ok {
				break
			}
			seg, err := expectStringSegment(tag, el)
			if err != nil {
				return nil, idx, err
			}
			segments = append(segments, seg)
		}
		return &ConstructedString{tag: tag, elements: segments, indefinite: true}, next, nil
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	end := next + n
	for next < end {
		el, after, err := decodeElement(data, next, st)
		if err != nil {
			return nil, idx, err
		}
		if after > end {
			return nil, idx, fmt.Errorf("%w: constructed string content overflows length", ErrDecode)
		}
		next = after
		seg, err := expectStringSegment(tag, el)
		if err != nil {
			return nil, idx, err
		}
		segments = append(segments, seg)
	}
	return &ConstructedString{tag: tag, elements: segments}, next, nil
}

func expectStringSegment(tag int, el Element) (StringElement, error) {
	se, ok := el.(StringElement)
	if !ok {
		return nil, fmt.Errorf("%w: constructed string must contain only string types", ErrDecode)
	}
	if se.TypeClass() != ClassUniversal || se.Tag() != tag {
		return nil, fmt.Errorf("%w: constructed string of tag %d cannot contain tag %d", ErrDecode, tag, se.Tag())
	}
	return se, nil
}
