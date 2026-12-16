// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package asn1

import (
	"fmt"
	"time"
)

// Unspecified wraps an [Element] and provides typed narrowing accessors.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\UnspecifiedType.
type Unspecified struct {
	el Element
}

// Wrap wraps el in an Unspecified value.
func Wrap(el Element) Unspecified {
	return Unspecified{el: el}
}

// Element returns the underlying ASN.1 element.
func (u Unspecified) Element() Element { return u.el }

// IsValid reports whether u wraps a non-nil element.
func (u Unspecified) IsValid() bool { return u.el != nil }

// TypeClass returns the underlying element's tag class.
func (u Unspecified) TypeClass() Class { return u.el.TypeClass() }

// Tag returns the underlying element's tag number.
func (u Unspecified) Tag() int { return u.el.Tag() }

// ToDER encodes the underlying element as DER.
func (u Unspecified) ToDER() ([]byte, error) {
	if u.el == nil {
		return nil, fmt.Errorf("%w: nil element", ErrUnexpectedType)
	}
	return u.el.ToDER()
}

// IsType reports whether the wrapped element matches a universal tag or
// pseudotype (TagAnyString, TagAnyTime, TagConstructedString).
//
// PHP equivalent: Element::isType().
func (u Unspecified) IsType(tag int) bool {
	if u.el == nil || u.el.TypeClass() == ClassContextSpecific {
		return false
	}
	if tag < 0 {
		switch tag {
		case TagAnyString:
			_, ok := u.el.(StringElement)
			return ok
		case TagAnyTime:
			switch u.el.(type) {
			case *UTCTime, *GeneralizedTime:
				return true
			default:
				return false
			}
		case TagConstructedString:
			_, ok := u.el.(*ConstructedString)
			return ok
		default:
			return false
		}
	}
	return u.el.TypeClass() == ClassUniversal && u.el.Tag() == tag
}

// IsTagged reports whether the wrapped element is a tagged type.
func (u Unspecified) IsTagged() bool {
	if u.el == nil {
		return false
	}
	_, ok := u.el.(TaggedElement)
	return ok
}

// AsSequence narrows u to *Sequence.
func (u Unspecified) AsSequence() (*Sequence, error) {
	v, ok := u.el.(*Sequence)
	if !ok {
		return nil, u.unexpected("SEQUENCE")
	}
	return v, nil
}

// AsSet narrows u to *Set.
func (u Unspecified) AsSet() (*Set, error) {
	v, ok := u.el.(*Set)
	if !ok {
		return nil, u.unexpected("SET")
	}
	return v, nil
}

// AsBoolean narrows u to *Boolean.
func (u Unspecified) AsBoolean() (*Boolean, error) {
	v, ok := u.el.(*Boolean)
	if !ok {
		return nil, u.unexpected("BOOLEAN")
	}
	return v, nil
}

// AsInteger narrows u to *Integer with TagInteger.
func (u Unspecified) AsInteger() (*Integer, error) {
	v, ok := u.el.(*Integer)
	if !ok || v.Tag() != TagInteger {
		return nil, u.unexpected("INTEGER")
	}
	return v, nil
}

// AsEnumerated narrows u to *Integer with TagEnumerated.
func (u Unspecified) AsEnumerated() (*Integer, error) {
	v, ok := u.el.(*Integer)
	if !ok || v.Tag() != TagEnumerated {
		return nil, u.unexpected("ENUMERATED")
	}
	return v, nil
}

// AsBitString narrows u to *BitString.
func (u Unspecified) AsBitString() (*BitString, error) {
	v, ok := u.el.(*BitString)
	if !ok {
		return nil, u.unexpected("BIT STRING")
	}
	return v, nil
}

// AsOctetString narrows u to *OctetString.
func (u Unspecified) AsOctetString() (*OctetString, error) {
	v, ok := u.el.(*OctetString)
	if !ok {
		return nil, u.unexpected("OCTET STRING")
	}
	return v, nil
}

// AsNull narrows u to *Null.
func (u Unspecified) AsNull() (*Null, error) {
	v, ok := u.el.(*Null)
	if !ok {
		return nil, u.unexpected("NULL")
	}
	return v, nil
}

// AsObjectIdentifier narrows u to *ObjectIdentifier with TagObjectIdentifier.
func (u Unspecified) AsObjectIdentifier() (*ObjectIdentifier, error) {
	v, ok := u.el.(*ObjectIdentifier)
	if !ok || v.Tag() != TagObjectIdentifier {
		return nil, u.unexpected("OBJECT IDENTIFIER")
	}
	return v, nil
}

// AsRelativeOID narrows u to *ObjectIdentifier with TagRelativeOID.
func (u Unspecified) AsRelativeOID() (*ObjectIdentifier, error) {
	v, ok := u.el.(*ObjectIdentifier)
	if !ok || v.Tag() != TagRelativeOID {
		return nil, u.unexpected("RELATIVE-OID")
	}
	return v, nil
}

// AsReal narrows u to *Real.
func (u Unspecified) AsReal() (*Real, error) {
	v, ok := u.el.(*Real)
	if !ok {
		return nil, u.unexpected("REAL")
	}
	return v, nil
}

// AsUTCTime narrows u to *UTCTime.
func (u Unspecified) AsUTCTime() (*UTCTime, error) {
	v, ok := u.el.(*UTCTime)
	if !ok {
		return nil, u.unexpected("UTCTime")
	}
	return v, nil
}

// AsGeneralizedTime narrows u to *GeneralizedTime.
func (u Unspecified) AsGeneralizedTime() (*GeneralizedTime, error) {
	v, ok := u.el.(*GeneralizedTime)
	if !ok {
		return nil, u.unexpected("GeneralizedTime")
	}
	return v, nil
}

// AsTime extracts a time.Time from either *UTCTime or *GeneralizedTime.
func (u Unspecified) AsTime() (time.Time, error) {
	switch v := u.el.(type) {
	case *UTCTime:
		return v.Time(), nil
	case *GeneralizedTime:
		return v.Time(), nil
	default:
		return time.Time{}, u.unexpected("Any Time")
	}
}

// AsString narrows u to any [StringElement] (primitive or constructed).
func (u Unspecified) AsString() (StringElement, error) {
	v, ok := u.el.(StringElement)
	if !ok {
		return nil, u.unexpected("Any String")
	}
	return v, nil
}

// AsPrimitiveString narrows u to *PrimitiveString with the expected universal tag.
func (u Unspecified) AsPrimitiveString(tag int) (*PrimitiveString, error) {
	v, ok := u.el.(*PrimitiveString)
	if !ok || v.Tag() != tag {
		return nil, u.unexpected(TagName(tag))
	}
	return v, nil
}

// AsTagged narrows u to a context-specific [TaggedElement], optionally checking
// that its tag equals expectedTag[0].
//
// PHP equivalent: UnspecifiedType::asTagged() / Element::expectTagged().
func (u Unspecified) AsTagged(expectedTag ...int) (TaggedElement, error) {
	v, ok := u.el.(TaggedElement)
	if !ok || u.el.TypeClass() != ClassContextSpecific {
		return nil, u.unexpected("CONTEXT SPECIFIC")
	}
	if len(expectedTag) > 0 && v.Tag() != expectedTag[0] {
		return nil, fmt.Errorf("%w: tag %d expected, got %d", ErrUnexpectedType, expectedTag[0], v.Tag())
	}
	return v, nil
}

// AsAnyTagged narrows u to any [TaggedElement] (context-specific, application, or private).
func (u Unspecified) AsAnyTagged() (TaggedElement, error) {
	v, ok := u.el.(TaggedElement)
	if !ok {
		return nil, u.unexpected("TAGGED")
	}
	return v, nil
}

func (u Unspecified) unexpected(want string) error {
	if u.el == nil {
		return fmt.Errorf("%w: %s expected, got nil", ErrUnexpectedType, want)
	}
	got := TagName(u.el.Tag())
	if u.el.TypeClass() != ClassUniversal {
		got = fmt.Sprintf("%s TAG %d", u.el.TypeClass(), u.el.Tag())
	}
	return fmt.Errorf("%w: %s expected, got %s", ErrUnexpectedType, want, got)
}
