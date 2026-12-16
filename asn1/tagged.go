// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package asn1

import (
	"bytes"
	"fmt"
)

// DERTagged represents a decoded tagged element whose concrete ASN.1 type is
// resolved lazily via [DERTagged.Explicit] or [DERTagged.Implicit].
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Tagged\DERTaggedType,
// ContextSpecificType, ApplicationType, PrivateType.
type DERTagged struct {
	id         Identifier
	raw        []byte // slice starting at length octets (for implicit decoding)
	content    []byte // slice containing only content octets (excluding EOC if indefinite)
	indefinite bool
	limits     Limits
}

// TypeClass returns the tag class (ContextSpecific, Application, or Private).
func (t *DERTagged) TypeClass() Class { return t.id.Class() }

// Tag returns the tag number.
func (t *DERTagged) Tag() int {
	v, _ := t.id.IntTag()
	return v
}

// IsConstructed reports whether the constructed bit was set.
func (t *DERTagged) IsConstructed() bool { return t.id.IsConstructed() }

// HasIndefiniteLength reports whether the element used indefinite length.
func (t *DERTagged) HasIndefiniteLength() bool { return t.indefinite }

func (t *DERTagged) contentDER() ([]byte, error) { return bytes.Clone(t.content), nil }

// ToDER re-encodes t as DER/BER.
func (t *DERTagged) ToDER() ([]byte, error) { return encodeElementDER(t) }

// Unspecified wraps t in an Unspecified value.
func (t *DERTagged) Unspecified() Unspecified { return Unspecified{el: t} }

// Explicit decodes the single wrapped element inside an explicitly tagged
// constructed wrapper.
//
// PHP equivalent: DERTaggedType::explicit().
func (t *DERTagged) Explicit() (Unspecified, error) {
	if !t.id.IsConstructed() {
		return Unspecified{}, fmt.Errorf("%w: explicitly tagged element must be constructed", ErrDecode)
	}
	st := newDecodeState(t.limits)
	el, next, err := decodeElement(t.content, 0, st)
	if err != nil {
		return Unspecified{}, err
	}
	if _, ok := el.(*EOC); ok {
		return Unspecified{}, fmt.Errorf("%w: explicitly tagged element must not hold an end-of-contents", ErrDecode)
	}
	if next != len(t.content) {
		return Unspecified{}, fmt.Errorf("%w: explicitly tagged element must hold exactly one element", ErrDecode)
	}
	return Unspecified{el: el}, nil
}

// Implicit re-interprets the tagged element as having the given tag and class
// (defaulting to ClassUniversal).
//
// PHP equivalent: DERTaggedType::implicit().
func (t *DERTagged) Implicit(tag int, class ...Class) (Unspecified, error) {
	cls := ClassUniversal
	if len(class) > 0 {
		cls = class[0]
	}
	id := t.id.WithClass(cls).WithTag(uint64(tag))
	st := newDecodeState(t.limits)
	if err := st.enter(); err != nil {
		return Unspecified{}, err
	}
	defer st.leave()
	el, _, err := decodeElementWithIdentifier(id, t.raw, 0, st)
	if err != nil {
		return Unspecified{}, err
	}
	return Unspecified{el: el}, nil
}

func decodeDERTagged(id Identifier, data []byte, idx int, st *decodeState) (*DERTagged, int, error) {
	if _, err := id.IntTag(); err != nil {
		return nil, idx, err
	}
	l, valueStart, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	var end int
	var contentEnd int
	if l.IsIndefinite() {
		if id.IsPrimitive() {
			return nil, idx, fmt.Errorf("%w: primitive type with indefinite length is not supported", ErrDecode)
		}
		after, err := skipIndefiniteContent(data, valueStart, st)
		if err != nil {
			return nil, idx, err
		}
		end = after
		contentEnd = after - 2 // exclude 00 00 EOC
	} else {
		n, err := l.Int()
		if err != nil {
			return nil, idx, err
		}
		end = valueStart + n
		contentEnd = end
	}
	return &DERTagged{
		id:         id,
		raw:        bytes.Clone(data[idx:end]),
		content:    bytes.Clone(data[valueStart:contentEnd]),
		indefinite: l.IsIndefinite(),
		limits:     st.limits,
	}, end, nil
}

func skipIndefiniteContent(data []byte, offset int, st *decodeState) (int, error) {
	idx := offset
	for {
		if idx >= len(data) {
			return idx, fmt.Errorf("%w: unexpected end of data while decoding indefinite length element", ErrDecode)
		}
		el, next, err := decodeElement(data, idx, st)
		if err != nil {
			return idx, err
		}
		idx = next
		if _, ok := el.(*EOC); ok {
			return idx, nil
		}
	}
}

// ExplicitlyTagged wraps an element with explicit tagging.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType.
type ExplicitlyTagged struct {
	class   Class
	tag     int
	element Element
}

// NewExplicitlyTagged creates an explicitly tagged wrapper. Class defaults to
// ClassContextSpecific.
//
// PHP equivalent: ExplicitlyTaggedType::create().
func NewExplicitlyTagged(tag int, el Element, class ...Class) *ExplicitlyTagged {
	cls := ClassContextSpecific
	if len(class) > 0 {
		cls = class[0]
	}
	return &ExplicitlyTagged{class: cls, tag: tag, element: el}
}

// TypeClass returns the wrapper class.
func (e *ExplicitlyTagged) TypeClass() Class { return e.class }

// Tag returns the wrapper tag number.
func (e *ExplicitlyTagged) Tag() int { return e.tag }

// IsConstructed returns true.
func (e *ExplicitlyTagged) IsConstructed() bool { return true }

// HasIndefiniteLength returns false.
func (e *ExplicitlyTagged) HasIndefiniteLength() bool { return false }

// Explicit returns the wrapped element.
func (e *ExplicitlyTagged) Explicit() (Unspecified, error) {
	return Unspecified{el: e.element}, nil
}

// Implicit is not supported on an explicitly tagged wrapper.
func (e *ExplicitlyTagged) Implicit(tag int, class ...Class) (Unspecified, error) {
	return Unspecified{}, fmt.Errorf("%w: cannot decode explicitly tagged element implicitly", ErrUnexpectedType)
}

func (e *ExplicitlyTagged) contentDER() ([]byte, error) {
	return e.element.ToDER()
}

// ToDER encodes e as DER.
func (e *ExplicitlyTagged) ToDER() ([]byte, error) { return encodeElementDER(e) }

// Unspecified wraps e in an Unspecified value.
func (e *ExplicitlyTagged) Unspecified() Unspecified { return Unspecified{el: e} }

// ImplicitlyTagged replaces an element's tag with an implicit tag.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType.
type ImplicitlyTagged struct {
	class   Class
	tag     int
	element Element
}

// NewImplicitlyTagged creates an implicitly tagged wrapper. Class defaults to
// ClassContextSpecific.
//
// PHP equivalent: ImplicitlyTaggedType::create().
func NewImplicitlyTagged(tag int, el Element, class ...Class) *ImplicitlyTagged {
	cls := ClassContextSpecific
	if len(class) > 0 {
		cls = class[0]
	}
	return &ImplicitlyTagged{class: cls, tag: tag, element: el}
}

// TypeClass returns the wrapper class.
func (i *ImplicitlyTagged) TypeClass() Class { return i.class }

// Tag returns the wrapper tag number.
func (i *ImplicitlyTagged) Tag() int { return i.tag }

// IsConstructed matches the underlying element's constructed bit.
func (i *ImplicitlyTagged) IsConstructed() bool { return i.element.IsConstructed() }

// HasIndefiniteLength returns false.
func (i *ImplicitlyTagged) HasIndefiniteLength() bool { return false }

// Explicit is not supported on an implicitly tagged wrapper.
func (i *ImplicitlyTagged) Explicit() (Unspecified, error) {
	return Unspecified{}, fmt.Errorf("%w: cannot decode implicitly tagged element explicitly", ErrUnexpectedType)
}

// Implicit checks that the wrapped element matches tag and class and returns it.
func (i *ImplicitlyTagged) Implicit(tag int, class ...Class) (Unspecified, error) {
	cls := ClassUniversal
	if len(class) > 0 {
		cls = class[0]
	}
	if i.element.TypeClass() != cls {
		return Unspecified{}, fmt.Errorf("%w: type class %s expected, got %s", ErrUnexpectedType, cls, i.element.TypeClass())
	}
	if cls == ClassUniversal {
		if !(Unspecified{el: i.element}).IsType(tag) {
			return Unspecified{}, fmt.Errorf("%w: %s expected, got %s", ErrUnexpectedType, TagName(tag), TagName(i.element.Tag()))
		}
	} else if i.element.Tag() != tag {
		return Unspecified{}, fmt.Errorf("%w: tag %d expected, got %d", ErrUnexpectedType, tag, i.element.Tag())
	}
	return Unspecified{el: i.element}, nil
}

func (i *ImplicitlyTagged) contentDER() ([]byte, error) {
	return i.element.contentDER()
}

// ToDER encodes i as DER.
func (i *ImplicitlyTagged) ToDER() ([]byte, error) { return encodeElementDER(i) }

// Unspecified wraps i in an Unspecified value.
func (i *ImplicitlyTagged) Unspecified() Unspecified { return Unspecified{el: i} }
