// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package asn1

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// EOC represents the ASN.1 End-of-Contents marker (tag 0x00).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\EOC.
type EOC struct{}

// NewEOC creates an EOC element.
func NewEOC() *EOC { return &EOC{} }

// TypeClass returns ClassUniversal.
func (e *EOC) TypeClass() Class { return ClassUniversal }

// Tag returns TagEOC.
func (e *EOC) Tag() int { return TagEOC }

// IsConstructed returns false.
func (e *EOC) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (e *EOC) HasIndefiniteLength() bool { return false }

func (e *EOC) contentDER() ([]byte, error) { return nil, nil }

// ToDER encodes the EOC marker (00 00).
func (e *EOC) ToDER() ([]byte, error) { return encodeElementDER(e) }

// Unspecified wraps e in an Unspecified value.
func (e *EOC) Unspecified() Unspecified { return Unspecified{el: e} }

func decodeEOC(id Identifier, data []byte, idx int) (*EOC, int, error) {
	if !id.IsPrimitive() {
		return nil, idx, fmt.Errorf("%w: EOC must be primitive", ErrDecode)
	}
	_, next, err := ExpectLengthFromDER(data, idx, 0)
	if err != nil {
		return nil, idx, err
	}
	return NewEOC(), next, nil
}

// Boolean represents an ASN.1 BOOLEAN element.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean.
type Boolean struct {
	val bool
}

// NewBoolean creates a BOOLEAN element.
func NewBoolean(v bool) *Boolean { return &Boolean{val: v} }

// Value returns the boolean value.
func (b *Boolean) Value() bool { return b.val }

// TypeClass returns ClassUniversal.
func (b *Boolean) TypeClass() Class { return ClassUniversal }

// Tag returns TagBoolean.
func (b *Boolean) Tag() int { return TagBoolean }

// IsConstructed returns false.
func (b *Boolean) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (b *Boolean) HasIndefiniteLength() bool { return false }

func (b *Boolean) contentDER() ([]byte, error) {
	if b.val {
		return []byte{0xFF}, nil
	}
	return []byte{0x00}, nil
}

// ToDER encodes b as DER.
func (b *Boolean) ToDER() ([]byte, error) { return encodeElementDER(b) }

// Unspecified wraps b in an Unspecified value.
func (b *Boolean) Unspecified() Unspecified { return Unspecified{el: b} }

func decodeBoolean(data []byte, idx int) (*Boolean, int, error) {
	_, next, err := ExpectLengthFromDER(data, idx, 1)
	if err != nil {
		return nil, idx, err
	}
	v := data[next]
	if v != 0x00 && v != 0xFF {
		return nil, idx, fmt.Errorf("%w: DER encoded boolean true must have all bits set to 1", ErrDecode)
	}
	return NewBoolean(v != 0), next + 1, nil
}

// Null represents an ASN.1 NULL element.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\NullType.
type Null struct{}

// NewNull creates a NULL element.
func NewNull() *Null { return &Null{} }

// TypeClass returns ClassUniversal.
func (n *Null) TypeClass() Class { return ClassUniversal }

// Tag returns TagNull.
func (n *Null) Tag() int { return TagNull }

// IsConstructed returns false.
func (n *Null) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (n *Null) HasIndefiniteLength() bool { return false }

func (n *Null) contentDER() ([]byte, error) { return nil, nil }

// ToDER encodes n as DER (05 00).
func (n *Null) ToDER() ([]byte, error) { return encodeElementDER(n) }

// Unspecified wraps n in an Unspecified value.
func (n *Null) Unspecified() Unspecified { return Unspecified{el: n} }

func decodeNull(id Identifier, data []byte, idx int) (*Null, int, error) {
	if !id.IsPrimitive() {
		return nil, idx, fmt.Errorf("%w: null value must be primitive", ErrDecode)
	}
	_, next, err := ExpectLengthFromDER(data, idx, 0)
	if err != nil {
		return nil, idx, err
	}
	return NewNull(), next, nil
}

// Integer represents an ASN.1 INTEGER (or ENUMERATED when tag == TagEnumerated).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\Integer and Enumerated.
type Integer struct {
	tag    int
	octets []byte // minimal two's-complement big-endian octets
}

// NewInteger creates an INTEGER from an int64.
func NewInteger(n int64) *Integer {
	return NewIntegerBig(big.NewInt(n))
}

// NewIntegerBig creates an INTEGER from a *big.Int.
func NewIntegerBig(n *big.Int) *Integer {
	if n == nil {
		n = big.NewInt(0)
	}
	return &Integer{
		tag:    TagInteger,
		octets: bigIntToSignedOctets(n),
	}
}

// NewIntegerString creates an INTEGER from a base-10 string.
func NewIntegerString(s string) (*Integer, error) {
	if !isDecimalIntString(s) {
		return nil, fmt.Errorf("%w: %q is not a valid integer", ErrInvalidValue, s)
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("%w: %q is not a valid integer", ErrInvalidValue, s)
	}
	return NewIntegerBig(n), nil
}

// NewEnumerated creates an ENUMERATED element from an int64.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\Enumerated::create().
func NewEnumerated(n int64) *Integer {
	i := NewInteger(n)
	i.tag = TagEnumerated
	return i
}

// NewEnumeratedBig creates an ENUMERATED element from a *big.Int.
func NewEnumeratedBig(n *big.Int) *Integer {
	i := NewIntegerBig(n)
	i.tag = TagEnumerated
	return i
}

// TypeClass returns ClassUniversal.
func (i *Integer) TypeClass() Class { return ClassUniversal }

// Tag returns TagInteger or TagEnumerated.
func (i *Integer) Tag() int {
	if i.tag == 0 {
		return TagInteger
	}
	return i.tag
}

// IsConstructed returns false.
func (i *Integer) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (i *Integer) HasIndefiniteLength() bool { return false }

func (i *Integer) contentDER() ([]byte, error) {
	if len(i.octets) == 0 {
		return []byte{0x00}, nil
	}
	return bytes.Clone(i.octets), nil
}

// ToDER encodes i as DER.
func (i *Integer) ToDER() ([]byte, error) { return encodeElementDER(i) }

// Unspecified wraps i in an Unspecified value.
func (i *Integer) Unspecified() Unspecified { return Unspecified{el: i} }

// SignedOctets returns a copy of the minimal two's-complement DER content octets.
func (i *Integer) SignedOctets() []byte {
	return bytes.Clone(i.octets)
}

// BigInt returns the integer value as a *big.Int.
//
// PHP equivalent: Integer::getValue().
func (i *Integer) BigInt() *big.Int {
	return signedOctetsToBigInt(i.octets)
}

// String returns the base-10 decimal representation of i.
//
// PHP equivalent: Integer::number().
func (i *Integer) String() string {
	return i.BigInt().String()
}

// Int64 returns the integer value as int64, failing if it overflows.
func (i *Integer) Int64() (int64, error) {
	if len(i.octets) > 8 {
		return 0, fmt.Errorf("%w: integer of %d octets is too large", ErrDecode, len(i.octets))
	}
	v := i.BigInt()
	if !v.IsInt64() {
		return 0, fmt.Errorf("%w: integer is too large", ErrDecode)
	}
	return v.Int64(), nil
}

// Int returns the integer value as int, failing if it overflows.
//
// PHP equivalent: Integer::intNumber().
func (i *Integer) Int() (int, error) {
	v, err := i.Int64()
	if err != nil {
		return 0, err
	}
	if v < math.MinInt || v > math.MaxInt {
		return 0, fmt.Errorf("%w: integer is too large", ErrDecode)
	}
	return int(v), nil
}

func decodeInteger(data []byte, idx int, tag int) (*Integer, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	if n == 0 {
		return nil, idx, fmt.Errorf("%w: integer must have at least one content octet", ErrDecode)
	}
	octets := data[next : next+n]
	if n >= 2 {
		first, second := octets[0], octets[1]
		if (first == 0x00 && (second&0x80) == 0) || (first == 0xFF && (second&0x80) != 0) {
			return nil, idx, fmt.Errorf("%w: integer value must be encoded in the minimum number of octets", ErrDecode)
		}
	}
	return &Integer{
		tag:    tag,
		octets: bytes.Clone(octets),
	}, next + n, nil
}

func isDecimalIntString(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// bigIntToSignedOctets encodes n into minimal big-endian two's-complement bytes.
func bigIntToSignedOctets(n *big.Int) []byte {
	if n.Sign() == 0 {
		return []byte{0x00}
	}
	if n.Sign() > 0 {
		b := n.Bytes()
		if (b[0] & 0x80) != 0 {
			out := make([]byte, len(b)+1)
			copy(out[1:], b)
			return out
		}
		return b
	}
	// Negative: compute two's complement using (-n - 1) inverted.
	// Let m = -n - 1 >= 0. Its minimal unsigned bytes inverted give two's complement;
	// if top bit of m is 1 (i.e. inverted top bit is 0), prepend 0xFF.
	m := new(big.Int).Neg(n)
	m.Sub(m, big.NewInt(1))
	if m.Sign() == 0 {
		return []byte{0xFF}
	}
	b := m.Bytes()
	if (b[0] & 0x80) != 0 {
		out := make([]byte, len(b)+1)
		out[0] = 0xFF
		for i, v := range b {
			out[i+1] = ^v
		}
		return out
	}
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = ^v
	}
	return out
}

func signedOctetsToBigInt(octets []byte) *big.Int {
	if len(octets) == 0 {
		return big.NewInt(0)
	}
	if (octets[0] & 0x80) == 0 {
		return new(big.Int).SetBytes(octets)
	}
	inv := make([]byte, len(octets))
	for i, v := range octets {
		inv[i] = ^v
	}
	n := new(big.Int).SetBytes(inv)
	n.Add(n, big.NewInt(1))
	return n.Neg(n)
}

// BitString represents an ASN.1 BIT STRING element.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\BitString.
type BitString struct {
	data       []byte
	unusedBits uint8
}

// NewBitString creates a BIT STRING element with unusedBits (0..7) unused
// trailing bits in the last octet.
//
// PHP equivalent: BitString::create().
func NewBitString(data []byte, unusedBits uint8) *BitString {
	return &BitString{
		data:       bytes.Clone(data),
		unusedBits: unusedBits,
	}
}

// TypeClass returns ClassUniversal.
func (b *BitString) TypeClass() Class { return ClassUniversal }

// Tag returns TagBitString.
func (b *BitString) Tag() int { return TagBitString }

// IsConstructed returns false.
func (b *BitString) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (b *BitString) HasIndefiniteLength() bool { return false }

// Bytes returns a copy of the bit string octets.
func (b *BitString) Bytes() []byte { return bytes.Clone(b.data) }

// String returns the bit string octets as a raw Go string.
func (b *BitString) String() string { return string(b.data) }

// UnusedBits returns the number of unused bits in the final octet.
func (b *BitString) UnusedBits() int { return int(b.unusedBits) }

// NumBits returns the total number of significant bits.
func (b *BitString) NumBits() int {
	return len(b.data)*8 - int(b.unusedBits)
}

// TestBit reports whether the bit at index idx (MSB of first octet is 0) is set.
//
// PHP equivalent: BitString::testBit().
func (b *BitString) TestBit(idx int) (bool, error) {
	if idx < 0 {
		return false, fmt.Errorf("%w: negative bit index %d", ErrOutOfBounds, idx)
	}
	oi := idx / 8
	if oi >= len(b.data) {
		return false, fmt.Errorf("%w: bit index %d out of bounds", ErrOutOfBounds, idx)
	}
	bi := idx % 8
	if oi == len(b.data)-1 && bi >= 8-int(b.unusedBits) {
		return false, fmt.Errorf("%w: bit index %d refers to an unused bit", ErrOutOfBounds, idx)
	}
	mask := byte(1 << (7 - bi))
	return (b.data[oi] & mask) != 0, nil
}

// Range extracts length bits starting at start as an unsigned base-10 integer.
//
// PHP equivalent: BitString::range().
func (b *BitString) Range(start, length int) (*big.Int, error) {
	if length == 0 {
		return big.NewInt(0), nil
	}
	if start < 0 || length < 0 || start+length > b.NumBits() {
		return nil, fmt.Errorf("%w: not enough bits for range [%d:%d]", ErrOutOfBounds, start, start+length)
	}
	val := big.NewInt(0)
	for i := 0; i < length; i++ {
		val.Lsh(val, 1)
		bit, err := b.TestBit(start + i)
		if err != nil {
			return nil, err
		}
		if bit {
			val.SetBit(val, 0, 1)
		}
	}
	return val, nil
}

// WithoutTrailingZeroes returns a copy of b with trailing zero bits removed, as
// required by DER for NamedBitList types (for example KeyUsage).
//
// PHP equivalent: BitString::withoutTrailingZeroes().
func (b *BitString) WithoutTrailingZeroes() *BitString {
	if len(b.data) == 0 {
		return NewBitString(nil, 0)
	}
	bits := bytes.Clone(b.data)
	// Clear any unused bits in the final octet before trimming.
	if b.unusedBits > 0 && b.unusedBits < 8 {
		bits[len(bits)-1] &^= byte((1 << b.unusedBits) - 1)
	}
	end := len(bits)
	for end > 0 && bits[end-1] == 0 {
		end--
	}
	if end == 0 {
		return NewBitString(nil, 0)
	}
	bits = bits[:end]
	last := bits[end-1]
	var unused uint8
	for (last & 0x01) == 0 {
		unused++
		last >>= 1
	}
	return NewBitString(bits, unused)
}

func (b *BitString) contentDER() ([]byte, error) {
	if b.unusedBits > 7 {
		return nil, fmt.Errorf("%w: unused bits must be 0..7", ErrInvalidValue)
	}
	if len(b.data) == 0 && b.unusedBits != 0 {
		return nil, fmt.Errorf("%w: empty bit string must have zero unused bits", ErrInvalidValue)
	}
	out := make([]byte, 1+len(b.data))
	out[0] = b.unusedBits
	copy(out[1:], b.data)
	if b.unusedBits != 0 && len(out) > 1 {
		out[len(out)-1] &^= byte((1 << b.unusedBits) - 1)
	}
	return out, nil
}

// ToDER encodes b as DER.
func (b *BitString) ToDER() ([]byte, error) { return encodeElementDER(b) }

// Unspecified wraps b in an Unspecified value.
func (b *BitString) Unspecified() Unspecified { return Unspecified{el: b} }

func decodeBitString(data []byte, idx int) (*BitString, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	if n < 1 {
		return nil, idx, fmt.Errorf("%w: bit string length must be at least 1", ErrDecode)
	}
	unused := data[next]
	if unused > 7 {
		return nil, idx, fmt.Errorf("%w: unused bits in a bit string must be less than 8", ErrDecode)
	}
	strLen := n - 1
	if strLen == 0 && unused != 0 {
		return nil, idx, fmt.Errorf("%w: empty bit string must have zero unused bits", ErrDecode)
	}
	var payload []byte
	if strLen > 0 {
		payload = bytes.Clone(data[next+1 : next+n])
		if unused != 0 {
			mask := byte((1 << unused) - 1)
			if (payload[len(payload)-1] & mask) != 0 {
				return nil, idx, fmt.Errorf("%w: DER encoded bit string must have zero padding", ErrDecode)
			}
		}
	}
	return &BitString{data: payload, unusedBits: unused}, next + n, nil
}

// OctetString represents an ASN.1 OCTET STRING element.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString.
type OctetString struct {
	data []byte
}

// NewOctetString creates an OCTET STRING element.
func NewOctetString(data []byte) *OctetString {
	return &OctetString{data: bytes.Clone(data)}
}

// TypeClass returns ClassUniversal.
func (o *OctetString) TypeClass() Class { return ClassUniversal }

// Tag returns TagOctetString.
func (o *OctetString) Tag() int { return TagOctetString }

// IsConstructed returns false.
func (o *OctetString) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (o *OctetString) HasIndefiniteLength() bool { return false }

// Bytes returns a copy of the octets.
func (o *OctetString) Bytes() []byte { return bytes.Clone(o.data) }

// String returns the octets as a raw Go string.
func (o *OctetString) String() string { return string(o.data) }

func (o *OctetString) contentDER() ([]byte, error) { return bytes.Clone(o.data), nil }

// ToDER encodes o as DER.
func (o *OctetString) ToDER() ([]byte, error) { return encodeElementDER(o) }

// Unspecified wraps o in an Unspecified value.
func (o *OctetString) Unspecified() Unspecified { return Unspecified{el: o} }

func decodeOctetString(data []byte, idx int) (*OctetString, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	return NewOctetString(data[next : next+n]), next + n, nil
}

// ObjectIdentifier represents an ASN.1 OBJECT IDENTIFIER (or RELATIVE-OID).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier and RelativeOID.
type ObjectIdentifier struct {
	tag    int
	oid    string
	subids []*big.Int
}

// NewObjectIdentifier creates an OBJECT IDENTIFIER from dotted notation.
//
// PHP equivalent: ObjectIdentifier::create().
func NewObjectIdentifier(oid string) (*ObjectIdentifier, error) {
	subids, err := parseDottedOID(oid)
	if err != nil {
		return nil, err
	}
	if len(subids) > 0 {
		if len(subids) < 2 {
			return nil, fmt.Errorf("%w: OID must have at least two nodes", ErrInvalidValue)
		}
		if subids[0].Cmp(big.NewInt(2)) > 0 {
			return nil, fmt.Errorf("%w: root arc must be in range 0..2", ErrInvalidValue)
		}
		if subids[0].Cmp(big.NewInt(2)) < 0 && subids[1].Cmp(big.NewInt(40)) >= 0 {
			return nil, fmt.Errorf("%w: second node must be in range 0..39 for root arcs 0 and 1", ErrInvalidValue)
		}
	}
	return &ObjectIdentifier{
		tag:    TagObjectIdentifier,
		oid:    oid,
		subids: subids,
	}, nil
}

// MustObjectIdentifier creates an OBJECT IDENTIFIER and panics if invalid.
// Intended for package-level constants and static well-known OIDs.
func MustObjectIdentifier(oid string) *ObjectIdentifier {
	v, err := NewObjectIdentifier(oid)
	if err != nil {
		panic(err)
	}
	return v
}

// NewRelativeOID creates a RELATIVE-OID from dotted notation.
//
// PHP equivalent: RelativeOID::create().
func NewRelativeOID(oid string) (*ObjectIdentifier, error) {
	subids, err := parseDottedOID(oid)
	if err != nil {
		return nil, err
	}
	return &ObjectIdentifier{
		tag:    TagRelativeOID,
		oid:    oid,
		subids: subids,
	}, nil
}

// TypeClass returns ClassUniversal.
func (o *ObjectIdentifier) TypeClass() Class { return ClassUniversal }

// Tag returns TagObjectIdentifier or TagRelativeOID.
func (o *ObjectIdentifier) Tag() int {
	if o.tag == 0 {
		return TagObjectIdentifier
	}
	return o.tag
}

// IsConstructed returns false.
func (o *ObjectIdentifier) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (o *ObjectIdentifier) HasIndefiniteLength() bool { return false }

// OID returns the dotted string representation.
func (o *ObjectIdentifier) OID() string { return o.oid }

// String returns the dotted string representation.
func (o *ObjectIdentifier) String() string { return o.oid }

func (o *ObjectIdentifier) contentDER() ([]byte, error) {
	subids := o.subids
	if o.Tag() == TagObjectIdentifier && len(subids) >= 2 {
		first := new(big.Int).Mul(subids[0], big.NewInt(40))
		first.Add(first, subids[1])
		combined := make([]*big.Int, 0, len(subids)-1)
		combined = append(combined, first)
		combined = append(combined, subids[2:]...)
		subids = combined
	}
	return encodeOIDSubIDs(subids), nil
}

// ToDER encodes o as DER.
func (o *ObjectIdentifier) ToDER() ([]byte, error) { return encodeElementDER(o) }

// Unspecified wraps o in an Unspecified value.
func (o *ObjectIdentifier) Unspecified() Unspecified { return Unspecified{el: o} }

func decodeObjectIdentifier(data []byte, idx int) (*ObjectIdentifier, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	if n == 0 {
		return nil, idx, fmt.Errorf("%w: object identifier must have at least one content octet", ErrDecode)
	}
	subids, err := decodeOIDSubIDs(data[next : next+n])
	if err != nil {
		return nil, idx, err
	}
	if len(subids) > 0 {
		var x, y *big.Int
		if subids[0].Cmp(big.NewInt(80)) < 0 {
			x = new(big.Int)
			y = new(big.Int)
			x.QuoRem(subids[0], big.NewInt(40), y)
		} else {
			x = big.NewInt(2)
			y = new(big.Int).Sub(subids[0], big.NewInt(80))
		}
		expanded := make([]*big.Int, 0, len(subids)+1)
		expanded = append(expanded, x, y)
		expanded = append(expanded, subids[1:]...)
		subids = expanded
	}
	return &ObjectIdentifier{
		tag:    TagObjectIdentifier,
		oid:    implodeSubIDs(subids),
		subids: subids,
	}, next + n, nil
}

func decodeRelativeOID(data []byte, idx int) (*ObjectIdentifier, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	subids, err := decodeOIDSubIDs(data[next : next+n])
	if err != nil {
		return nil, idx, err
	}
	return &ObjectIdentifier{
		tag:    TagRelativeOID,
		oid:    implodeSubIDs(subids),
		subids: subids,
	}, next + n, nil
}

func parseDottedOID(oid string) ([]*big.Int, error) {
	if oid == "" {
		return nil, nil
	}
	parts := strings.Split(oid, ".")
	subids := make([]*big.Int, len(parts))
	for i, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("%w: %q is not a number", ErrInvalidValue, p)
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return nil, fmt.Errorf("%w: %q is not a number", ErrInvalidValue, p)
			}
		}
		n, ok := new(big.Int).SetString(p, 10)
		if !ok || n.Sign() < 0 {
			return nil, fmt.Errorf("%w: %q is not a number", ErrInvalidValue, p)
		}
		subids[i] = n
	}
	return subids, nil
}

func implodeSubIDs(subids []*big.Int) string {
	parts := make([]string, len(subids))
	for i, s := range subids {
		parts[i] = s.String()
	}
	return strings.Join(parts, ".")
}

func encodeOIDSubIDs(subids []*big.Int) []byte {
	var out []byte
	mask7 := big.NewInt(0x7F)
	limit := big.NewInt(128)
	for _, s := range subids {
		if s.Cmp(limit) < 0 {
			out = append(out, byte(s.Int64()))
			continue
		}
		v := new(big.Int).Set(s)
		var rev []byte
		tmp := new(big.Int)
		for v.Sign() > 0 {
			tmp.And(v, mask7)
			rev = append(rev, byte(tmp.Int64()))
			v.Rsh(v, 7)
		}
		for i := len(rev) - 1; i > 0; i-- {
			out = append(out, rev[i]|0x80)
		}
		out = append(out, rev[0])
	}
	return out
}

func decodeOIDSubIDs(data []byte) ([]*big.Int, error) {
	if len(data) > 1024 {
		return nil, fmt.Errorf("%w: OID exceeds 1024 bytes", ErrDecode)
	}
	var subids []*big.Int
	idx := 0
	for idx < len(data) {
		var val uint64
		first := true
		octets := 0
		for {
			if idx >= len(data) {
				return nil, fmt.Errorf("%w: unexpected end of data in OID", ErrDecode)
			}
			octets++
			if octets > MaxBase128Octets {
				return nil, fmt.Errorf("%w: OID sub-identifier is too long", ErrDecode)
			}
			b := data[idx]
			idx++
			if first && b == 0x80 {
				return nil, fmt.Errorf("%w: leading zero octet in OID sub-identifier", ErrDecode)
			}
			first = false
			val = (val << 7) | uint64(b&0x7F)
			if (b & 0x80) == 0 {
				break
			}
		}
		subids = append(subids, new(big.Int).SetUint64(val))
	}
	return subids, nil
}

// UTCTime represents an ASN.1 UTCTime element (RFC 5280 century pivot at 50).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\UTCTime.
type UTCTime struct {
	t time.Time
}

// NewUTCTime creates a UTCTime element normalized to UTC.
func NewUTCTime(t time.Time) *UTCTime {
	return &UTCTime{t: t.UTC().Truncate(time.Second)}
}

// TypeClass returns ClassUniversal.
func (u *UTCTime) TypeClass() Class { return ClassUniversal }

// Tag returns TagUTCTime.
func (u *UTCTime) Tag() int { return TagUTCTime }

// IsConstructed returns false.
func (u *UTCTime) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (u *UTCTime) HasIndefiniteLength() bool { return false }

// Time returns the decoded UTC timestamp.
func (u *UTCTime) Time() time.Time { return u.t }

func (u *UTCTime) contentDER() ([]byte, error) {
	return []byte(u.t.UTC().Format("060102150405Z")), nil
}

// ToDER encodes u as DER.
func (u *UTCTime) ToDER() ([]byte, error) { return encodeElementDER(u) }

// Unspecified wraps u in an Unspecified value.
func (u *UTCTime) Unspecified() Unspecified { return Unspecified{el: u} }

func decodeUTCTime(data []byte, idx int) (*UTCTime, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	s := string(data[next : next+n])
	// Exact format: YYMMDDhhmmssZ (13 ASCII bytes).
	if len(s) != 13 || s[12] != 'Z' {
		return nil, idx, fmt.Errorf("%w: invalid UTCTime format", ErrDecode)
	}
	yy, ok1 := parseDigits(s[0:2])
	mm, ok2 := parseDigits(s[2:4])
	dd, ok3 := parseDigits(s[4:6])
	hh, ok4 := parseDigits(s[6:8])
	mi, ok5 := parseDigits(s[8:10])
	ss, ok6 := parseDigits(s[10:12])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return nil, idx, fmt.Errorf("%w: invalid UTCTime format", ErrDecode)
	}
	year := 2000 + yy
	if yy >= 50 {
		year = 1900 + yy
	}
	t, err := validateCalendarTime(year, mm, dd, hh, mi, ss, 0)
	if err != nil {
		return nil, idx, err
	}
	return &UTCTime{t: t}, next + n, nil
}

// GeneralizedTime represents an ASN.1 GeneralizedTime element.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\GeneralizedTime.
type GeneralizedTime struct {
	t time.Time
}

// NewGeneralizedTime creates a GeneralizedTime element normalized to UTC.
func NewGeneralizedTime(t time.Time) *GeneralizedTime {
	return &GeneralizedTime{t: t.UTC()}
}

// TypeClass returns ClassUniversal.
func (g *GeneralizedTime) TypeClass() Class { return ClassUniversal }

// Tag returns TagGeneralizedTime.
func (g *GeneralizedTime) Tag() int { return TagGeneralizedTime }

// IsConstructed returns false.
func (g *GeneralizedTime) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (g *GeneralizedTime) HasIndefiniteLength() bool { return false }

// Time returns the decoded UTC timestamp.
func (g *GeneralizedTime) Time() time.Time { return g.t }

func (g *GeneralizedTime) contentDER() ([]byte, error) {
	utc := g.t.UTC()
	base := utc.Format("20060102150405")
	// Match PHP DateTimeImmutable::format('u') (microsecond precision), omitting trailing zeros.
	usec := utc.Nanosecond() / 1000
	if usec != 0 {
		frac := strings.TrimRight(fmt.Sprintf("%06d", usec), "0")
		return []byte(base + "." + frac + "Z"), nil
	}
	return []byte(base + "Z"), nil
}

// ToDER encodes g as DER.
func (g *GeneralizedTime) ToDER() ([]byte, error) { return encodeElementDER(g) }

// Unspecified wraps g in an Unspecified value.
func (g *GeneralizedTime) Unspecified() Unspecified { return Unspecified{el: g} }

func decodeGeneralizedTime(data []byte, idx int) (*GeneralizedTime, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	s := string(data[next : next+n])
	// YYYYMMDDhhmmss[.frac]Z
	if len(s) < 15 || s[len(s)-1] != 'Z' {
		return nil, idx, fmt.Errorf("%w: invalid GeneralizedTime format", ErrDecode)
	}
	year, ok0 := parseDigits(s[0:4])
	mm, ok1 := parseDigits(s[4:6])
	dd, ok2 := parseDigits(s[6:8])
	hh, ok3 := parseDigits(s[8:10])
	mi, ok4 := parseDigits(s[10:12])
	ss, ok5 := parseDigits(s[12:14])
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return nil, idx, fmt.Errorf("%w: invalid GeneralizedTime format", ErrDecode)
	}
	nsec := 0
	middle := s[14 : len(s)-1]
	if middle != "" {
		if middle[0] != '.' || len(middle) < 2 {
			return nil, idx, fmt.Errorf("%w: invalid GeneralizedTime format", ErrDecode)
		}
		frac := middle[1:]
		for i := 0; i < len(frac); i++ {
			if frac[i] < '0' || frac[i] > '9' {
				return nil, idx, fmt.Errorf("%w: invalid GeneralizedTime format", ErrDecode)
			}
		}
		if frac[len(frac)-1] == '0' {
			return nil, idx, fmt.Errorf("%w: fractional seconds must omit trailing zeroes", ErrDecode)
		}
		// Scale fractional seconds to nanoseconds (matching PHP's microsecond precision up to 9 digits).
		padded := frac
		if len(padded) > 9 {
			padded = padded[:9]
		}
		for len(padded) < 9 {
			padded += "0"
		}
		v, err := strconv.Atoi(padded)
		if err != nil {
			return nil, idx, fmt.Errorf("%w: invalid GeneralizedTime fractional seconds", ErrDecode)
		}
		nsec = v
	}
	t, err := validateCalendarTime(year, mm, dd, hh, mi, ss, nsec)
	if err != nil {
		return nil, idx, err
	}
	return &GeneralizedTime{t: t}, next + n, nil
}

func parseDigits(s string) (int, bool) {
	v := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		v = v*10 + int(s[i]-'0')
	}
	return v, true
}

func validateCalendarTime(year, month, day, hour, minute, second, nsec int) (time.Time, error) {
	if month < 1 || month > 12 || day < 1 || day > 31 ||
		hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 {
		return time.Time{}, fmt.Errorf("%w: invalid time component", ErrDecode)
	}
	t := time.Date(year, time.Month(month), day, hour, minute, second, nsec, time.UTC)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day ||
		t.Hour() != hour || t.Minute() != minute || t.Second() != second {
		return time.Time{}, fmt.Errorf("%w: calendar time rolled over", ErrDecode)
	}
	return t, nil
}
