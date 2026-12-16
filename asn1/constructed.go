// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package asn1

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
)

// structure holds shared implementation for SEQUENCE and SET.
type structure struct {
	tag        int
	elements   []Element
	indefinite bool
}

func (s *structure) TypeClass() Class          { return ClassUniversal }
func (s *structure) Tag() int                  { return s.tag }
func (s *structure) IsConstructed() bool       { return true }
func (s *structure) HasIndefiniteLength() bool { return s.indefinite }

func (s *structure) Len() int { return len(s.elements) }

func (s *structure) Elements() []Unspecified {
	out := make([]Unspecified, len(s.elements))
	for i, el := range s.elements {
		out[i] = Unspecified{el: el}
	}
	return out
}

func (s *structure) At(idx int) (Unspecified, error) {
	if idx < 0 || idx >= len(s.elements) {
		return Unspecified{}, fmt.Errorf("%w: structure has no element at index %d", ErrOutOfBounds, idx)
	}
	return Unspecified{el: s.elements[idx]}, nil
}

func (s *structure) Has(idx int, expectedTag ...int) bool {
	if idx < 0 || idx >= len(s.elements) {
		return false
	}
	if len(expectedTag) > 0 {
		return Unspecified{el: s.elements[idx]}.IsType(expectedTag[0])
	}
	return true
}

func (s *structure) HasTagged(tag int) bool {
	for _, el := range s.elements {
		if el.TypeClass() == ClassContextSpecific && el.Tag() == tag {
			return true
		}
	}
	return false
}

func (s *structure) GetTagged(tag int) (TaggedElement, error) {
	var found TaggedElement
	for _, el := range s.elements {
		if el.TypeClass() == ClassContextSpecific && el.Tag() == tag {
			if te, ok := el.(TaggedElement); ok {
				found = te
			}
		}
	}
	if found == nil {
		return nil, fmt.Errorf("%w: no tagged element for tag %d", ErrOutOfBounds, tag)
	}
	return found, nil
}

// AssertUniqueTagged checks that no context-specific tag appears more than once.
//
// PHP equivalent: Structure::assertUniqueTaggedElements().
func (s *structure) AssertUniqueTagged(what string) error {
	seen := make(map[int]struct{})
	for _, el := range s.elements {
		if el.TypeClass() != ClassContextSpecific {
			continue
		}
		t := el.Tag()
		if _, dup := seen[t]; dup {
			return fmt.Errorf("%w: %s has more than one [%d] element", ErrDecode, what, t)
		}
		seen[t] = struct{}{}
	}
	return nil
}

// AssertTaggedFields verifies that every element from offset onward is a
// context-specific tagged field from tags, each appearing at most once in
// strictly ascending tag order.
//
// PHP equivalent: Structure::assertTaggedFields().
func (s *structure) AssertTaggedFields(what string, offset int, tags ...int) error {
	prev := -1
	for idx := offset; idx < len(s.elements); idx++ {
		el := s.elements[idx]
		tag := -1
		if el.TypeClass() == ClassContextSpecific {
			tag = el.Tag()
		}
		if tag <= prev || !slices.Contains(tags, tag) {
			return fmt.Errorf("%w: %s has an unexpected element at index %d", ErrDecode, what, idx)
		}
		prev = tag
	}
	return nil
}

func (s *structure) contentDER() ([]byte, error) {
	var buf bytes.Buffer
	for _, el := range s.elements {
		der, err := el.ToDER()
		if err != nil {
			return nil, err
		}
		buf.Write(der)
	}
	return buf.Bytes(), nil
}

// Sequence represents an ASN.1 SEQUENCE or SEQUENCE OF element.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence.
type Sequence struct {
	structure
}

// NewSequence creates a SEQUENCE containing elements.
//
// PHP equivalent: Sequence::create().
func NewSequence(elements ...Element) *Sequence {
	out := make([]Element, 0, len(elements))
	for _, el := range elements {
		if el != nil {
			out = append(out, el)
		}
	}
	return &Sequence{structure: structure{tag: TagSequence, elements: out}}
}

// ToDER encodes s as DER.
func (s *Sequence) ToDER() ([]byte, error) { return encodeElementDER(s) }

// Unspecified wraps s in an Unspecified value.
func (s *Sequence) Unspecified() Unspecified { return Unspecified{el: s} }

// WithIndefiniteLength returns a copy with indefinite-length encoding toggled.
func (s *Sequence) WithIndefiniteLength(indefinite bool) *Sequence {
	cp := *s
	cp.elements = slices.Clone(s.elements)
	cp.indefinite = indefinite
	return &cp
}

// WithAppended returns a copy with el appended.
func (s *Sequence) WithAppended(el Element) *Sequence {
	elems := append(slices.Clone(s.elements), el)
	return &Sequence{structure: structure{tag: TagSequence, elements: elems, indefinite: s.indefinite}}
}

// WithPrepended returns a copy with el prepended.
func (s *Sequence) WithPrepended(el Element) *Sequence {
	elems := make([]Element, 0, len(s.elements)+1)
	elems = append(elems, el)
	elems = append(elems, s.elements...)
	return &Sequence{structure: structure{tag: TagSequence, elements: elems, indefinite: s.indefinite}}
}

// WithReplaced returns a copy with the element at idx replaced by el.
func (s *Sequence) WithReplaced(idx int, el Element) (*Sequence, error) {
	if idx < 0 || idx >= len(s.elements) {
		return nil, fmt.Errorf("%w: structure has no element at index %d", ErrOutOfBounds, idx)
	}
	elems := slices.Clone(s.elements)
	elems[idx] = el
	return &Sequence{structure: structure{tag: TagSequence, elements: elems, indefinite: s.indefinite}}, nil
}

// WithInserted returns a copy with el inserted at idx.
func (s *Sequence) WithInserted(idx int, el Element) (*Sequence, error) {
	if idx < 0 || idx > len(s.elements) {
		return nil, fmt.Errorf("%w: index %d out of bounds", ErrOutOfBounds, idx)
	}
	elems := slices.Insert(slices.Clone(s.elements), idx, el)
	return &Sequence{structure: structure{tag: TagSequence, elements: elems, indefinite: s.indefinite}}, nil
}

// WithoutElement returns a copy with the element at idx removed.
func (s *Sequence) WithoutElement(idx int) (*Sequence, error) {
	if idx < 0 || idx >= len(s.elements) {
		return nil, fmt.Errorf("%w: structure has no element at index %d", ErrOutOfBounds, idx)
	}
	elems := slices.Delete(slices.Clone(s.elements), idx, idx+1)
	return &Sequence{structure: structure{tag: TagSequence, elements: elems, indefinite: s.indefinite}}, nil
}

// Set represents an ASN.1 SET or SET OF element.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Constructed\Set.
type Set struct {
	structure
}

// NewSet creates a SET containing elements.
//
// PHP equivalent: Set::create().
func NewSet(elements ...Element) *Set {
	out := make([]Element, 0, len(elements))
	for _, el := range elements {
		if el != nil {
			out = append(out, el)
		}
	}
	return &Set{structure: structure{tag: TagSet, elements: out}}
}

// ToDER encodes s as DER.
func (s *Set) ToDER() ([]byte, error) { return encodeElementDER(s) }

// Unspecified wraps s in an Unspecified value.
func (s *Set) Unspecified() Unspecified { return Unspecified{el: s} }

// WithIndefiniteLength returns a copy with indefinite-length encoding toggled.
func (s *Set) WithIndefiniteLength(indefinite bool) *Set {
	cp := *s
	cp.elements = slices.Clone(s.elements)
	cp.indefinite = indefinite
	return &cp
}

// SortedSet returns a copy sorted by canonical tag order (X.690 SET DER).
//
// PHP equivalent: Set::sortedSet().
func (s *Set) SortedSet() *Set {
	elems := slices.Clone(s.elements)
	sort.SliceStable(elems, func(i, j int) bool {
		if elems[i].TypeClass() != elems[j].TypeClass() {
			return elems[i].TypeClass() < elems[j].TypeClass()
		}
		return elems[i].Tag() < elems[j].Tag()
	})
	return &Set{structure: structure{tag: TagSet, elements: elems, indefinite: s.indefinite}}
}

// SortedSetOf returns a copy sorted lexicographically by encoded DER bytes
// (X.690 SET OF DER).
//
// PHP equivalent: Set::sortedSetOf().
func (s *Set) SortedSetOf() (*Set, error) {
	type item struct {
		el  Element
		der []byte
	}
	items := make([]item, len(s.elements))
	for i, el := range s.elements {
		der, err := el.ToDER()
		if err != nil {
			return nil, err
		}
		items[i] = item{el: el, der: der}
	}
	sort.SliceStable(items, func(i, j int) bool {
		return bytes.Compare(items[i].der, items[j].der) < 0
	})
	elems := make([]Element, len(items))
	for i, it := range items {
		elems[i] = it.el
	}
	return &Set{structure: structure{tag: TagSet, elements: elems, indefinite: s.indefinite}}, nil
}

// ExplodeDER splits a definite-length constructed DER element into the raw DER
// byte slices of its immediate children without recursively decoding them.
//
// PHP equivalent: Structure::explodeDER().
func ExplodeDER(data []byte) ([][]byte, error) {
	id, offset, err := IdentifierFromDER(data, 0)
	if err != nil {
		return nil, err
	}
	if !id.IsConstructed() {
		return nil, fmt.Errorf("%w: element is not constructed", ErrDecode)
	}
	l, offset, err := ExpectLengthFromDER(data, offset, -1)
	if err != nil {
		return nil, err
	}
	if l.IsIndefinite() {
		return nil, fmt.Errorf("%w: explode not implemented for indefinite length encoding", ErrDecode)
	}
	total, err := l.Int()
	if err != nil {
		return nil, err
	}
	end := offset + total
	var parts [][]byte
	for offset < end {
		start := offset
		_, afterID, err := IdentifierFromDER(data, offset)
		if err != nil {
			return nil, err
		}
		childLen, afterLen, err := ExpectLengthFromDER(data, afterID, -1)
		if err != nil {
			return nil, err
		}
		n, err := childLen.Int()
		if err != nil {
			return nil, err
		}
		childEnd := afterLen + n
		if childEnd > end {
			return nil, fmt.Errorf("%w: child overflows constructed length", ErrDecode)
		}
		parts = append(parts, bytes.Clone(data[start:childEnd]))
		offset = childEnd
	}
	return parts, nil
}

func decodeSequence(id Identifier, data []byte, idx int, st *decodeState) (*Sequence, int, error) {
	elems, indef, next, err := decodeStructure(id, data, idx, st)
	if err != nil {
		return nil, idx, err
	}
	return &Sequence{structure: structure{tag: TagSequence, elements: elems, indefinite: indef}}, next, nil
}

func decodeSet(id Identifier, data []byte, idx int, st *decodeState) (*Set, int, error) {
	elems, indef, next, err := decodeStructure(id, data, idx, st)
	if err != nil {
		return nil, idx, err
	}
	return &Set{structure: structure{tag: TagSet, elements: elems, indefinite: indef}}, next, nil
}

func decodeStructure(id Identifier, data []byte, idx int, st *decodeState) ([]Element, bool, int, error) {
	if !id.IsConstructed() {
		return nil, false, idx, fmt.Errorf("%w: structured element must have constructed bit set", ErrDecode)
	}
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, false, idx, err
	}
	var elems []Element
	if l.IsIndefinite() {
		for {
			if next >= len(data) {
				return nil, false, idx, fmt.Errorf("%w: unexpected end of data while decoding indefinite length structure", ErrDecode)
			}
			el, after, err := decodeElement(data, next, st)
			if err != nil {
				return nil, false, idx, err
			}
			next = after
			if _, ok := el.(*EOC); ok {
				break
			}
			elems = append(elems, el)
		}
		return elems, true, next, nil
	}
	n, err := l.Int()
	if err != nil {
		return nil, false, idx, err
	}
	end := next + n
	for next < end {
		el, after, err := decodeElement(data, next, st)
		if err != nil {
			return nil, false, idx, err
		}
		if after > end {
			return nil, false, idx, fmt.Errorf("%w: structure content overflows length", ErrDecode)
		}
		if _, ok := el.(*EOC); ok {
			return nil, false, idx, fmt.Errorf("%w: end-of-contents is not allowed in a definite length structure", ErrDecode)
		}
		elems = append(elems, el)
		next = after
	}
	return elems, false, next, nil
}
