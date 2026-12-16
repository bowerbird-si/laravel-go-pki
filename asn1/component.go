// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package asn1

import (
	"fmt"
	"math"
	"math/big"
)

// Identifier represents BER/DER identifier octets.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Component\Identifier.
type Identifier struct {
	class       Class
	constructed bool
	tag         uint64
}

// NewIdentifier constructs an ASN.1 identifier.
//
// PHP equivalent: Identifier::create().
func NewIdentifier(class Class, constructed bool, tag uint64) Identifier {
	return Identifier{
		class:       class & 0b11,
		constructed: constructed,
		tag:         tag,
	}
}

// IdentifierFromDER decodes an ASN.1 identifier starting at offset.
//
// PHP equivalent: Identifier::fromDER().
func IdentifierFromDER(data []byte, offset int) (Identifier, int, error) {
	if offset < 0 || offset >= len(data) {
		return Identifier{}, offset, fmt.Errorf("%w: invalid offset while decoding identifier", ErrDecode)
	}
	b := data[offset]
	offset++
	class := Class((b & 0b11000000) >> 6)
	constructed := (b & 0b00100000) != 0
	tag := uint64(b & 0b00011111)
	if tag == 0x1F {
		var err error
		tag, offset, err = decodeLongFormTag(data, offset)
		if err != nil {
			return Identifier{}, offset, err
		}
	}
	return Identifier{
		class:       class,
		constructed: constructed,
		tag:         tag,
	}, offset, nil
}

func decodeLongFormTag(data []byte, offset int) (uint64, int, error) {
	var tag uint64
	first := true
	octets := 0
	for {
		if offset >= len(data) {
			return 0, offset, fmt.Errorf("%w: unexpected end of data while decoding long form identifier", ErrDecode)
		}
		octets++
		if octets > MaxBase128Octets {
			return 0, offset, fmt.Errorf("%w: long form identifier is too long", ErrDecode)
		}
		b := data[offset]
		offset++
		if first && b == 0x80 {
			return 0, offset, fmt.Errorf("%w: leading zero octet in a long form tag number", ErrDecode)
		}
		first = false
		tag = (tag << 7) | uint64(b&0x7F)
		if (b & 0x80) == 0 {
			break
		}
	}
	if tag < 0x1F {
		return 0, offset, fmt.Errorf("%w: tag number must be encoded in the short form", ErrDecode)
	}
	return tag, offset, nil
}

// ToDER encodes the identifier to DER octets.
//
// PHP equivalent: Identifier::toDER().
func (id Identifier) ToDER() []byte {
	first := byte(id.class) << 6
	if id.constructed {
		first |= 0x20
	}
	if id.tag < 0x1F {
		return []byte{first | byte(id.tag)}
	}
	var octets []byte
	t := id.tag
	for t > 0 {
		octets = append(octets, byte(0x80|(t&0x7F)))
		t >>= 7
	}
	octets[0] &= 0x7F
	out := make([]byte, 0, 1+len(octets))
	out = append(out, first|0x1F)
	for i := len(octets) - 1; i >= 0; i-- {
		out = append(out, octets[i])
	}
	return out
}

// Class returns the identifier class.
func (id Identifier) Class() Class { return id.class }

// IsUniversal reports whether the identifier is in the universal class.
func (id Identifier) IsUniversal() bool { return id.class == ClassUniversal }

// IsApplication reports whether the identifier is in the application class.
func (id Identifier) IsApplication() bool { return id.class == ClassApplication }

// IsContextSpecific reports whether the identifier is in the context-specific class.
func (id Identifier) IsContextSpecific() bool { return id.class == ClassContextSpecific }

// IsPrivate reports whether the identifier is in the private class.
func (id Identifier) IsPrivate() bool { return id.class == ClassPrivate }

// IsPrimitive reports whether the P/C bit is 0.
func (id Identifier) IsPrimitive() bool { return !id.constructed }

// IsConstructed reports whether the P/C bit is 1.
func (id Identifier) IsConstructed() bool { return id.constructed }

// Tag returns the tag number as uint64.
func (id Identifier) Tag() uint64 { return id.tag }

// IntTag returns the tag number as int, rejecting tags that overflow int.
//
// PHP equivalent: Identifier::intTag().
func (id Identifier) IntTag() (int, error) {
	if id.tag > uint64(math.MaxInt) {
		return 0, fmt.Errorf("%w: tag number %d is too large", ErrDecode, id.tag)
	}
	return int(id.tag), nil
}

// WithClass returns a copy of id with the given class.
func (id Identifier) WithClass(class Class) Identifier {
	id.class = class & 0b11
	return id
}

// WithTag returns a copy of id with the given tag number.
func (id Identifier) WithTag(tag uint64) Identifier {
	id.tag = tag
	return id
}

// Length represents BER/DER length octets.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Component\Length.
type Length struct {
	length     *big.Int
	indefinite bool
}

// NewLength constructs a Length component.
//
// PHP equivalent: Length::create().
func NewLength(length uint64, indefinite bool) Length {
	return Length{
		length:     new(big.Int).SetUint64(length),
		indefinite: indefinite,
	}
}

// LengthFromDER decodes BER/DER length octets starting at offset.
//
// PHP equivalent: Length::fromDER().
func LengthFromDER(data []byte, offset int) (Length, int, error) {
	if offset < 0 || offset >= len(data) {
		return Length{}, offset, fmt.Errorf("%w: unexpected end of data while decoding length", ErrDecode)
	}
	b := data[offset]
	offset++
	val := int(b & 0x7F)
	if (b & 0x80) == 0 {
		return Length{length: big.NewInt(int64(val))}, offset, nil
	}
	if val == 0 {
		return Length{}, offset, fmt.Errorf("%w: indefinite length encoding (0x80) is not allowed in DER", ErrDecode)
	}
	if val == 127 {
		return Length{}, offset, fmt.Errorf("%w: invalid number of length octets", ErrDecode)
	}
	if offset+val > len(data) {
		return Length{}, offset, fmt.Errorf("%w: unexpected end of data while decoding long form length", ErrDecode)
	}
	if data[offset] == 0x00 {
		return Length{}, offset, fmt.Errorf("%w: leading zero octet in a long form length", ErrDecode)
	}
	num := new(big.Int).SetBytes(data[offset : offset+val])
	offset += val
	if num.Cmp(big.NewInt(128)) < 0 {
		return Length{}, offset, fmt.Errorf("%w: length must be encoded in the short form", ErrDecode)
	}
	return Length{length: num}, offset, nil
}

// ExpectLengthFromDER decodes a length and validates it against the remaining
// bytes of data and (when expected >= 0) an exact expected length.
//
// PHP equivalent: Length::expectFromDER().
func ExpectLengthFromDER(data []byte, offset int, expected int) (Length, int, error) {
	l, idx, err := LengthFromDER(data, offset)
	if err != nil {
		return Length{}, offset, err
	}
	if expected >= 0 {
		if l.indefinite {
			return Length{}, offset, fmt.Errorf("%w: expected length %d, got indefinite", ErrDecode, expected)
		}
		got, err := l.Int()
		if err != nil {
			return Length{}, offset, err
		}
		if got != expected {
			return Length{}, offset, fmt.Errorf("%w: expected length %d, got %d", ErrDecode, expected, got)
		}
	}
	if !l.indefinite {
		remaining := big.NewInt(int64(len(data) - idx))
		if l.length.Cmp(remaining) > 0 {
			return Length{}, offset, fmt.Errorf("%w: length %s overflows data, %d bytes left", ErrDecode, l.length.String(), len(data)-idx)
		}
	}
	return l, idx, nil
}

// ToDER encodes the length to DER octets.
//
// PHP equivalent: Length::toDER().
func (l Length) ToDER() ([]byte, error) {
	if l.indefinite {
		return []byte{0x80}, nil
	}
	num := l.length
	if num == nil {
		num = big.NewInt(0)
	}
	if num.Sign() < 0 {
		return nil, fmt.Errorf("%w: negative length", ErrInvalidValue)
	}
	if num.Cmp(big.NewInt(127)) <= 0 {
		return []byte{byte(num.Int64())}, nil
	}
	octets := num.Bytes()
	if len(octets) >= 127 {
		return nil, fmt.Errorf("%w: too many length octets", ErrInvalidValue)
	}
	out := make([]byte, 0, 1+len(octets))
	out = append(out, byte(0x80|len(octets)))
	out = append(out, octets...)
	return out, nil
}

// IsIndefinite reports whether the length is indefinite (0x80).
func (l Length) IsIndefinite() bool { return l.indefinite }

// BigInt returns a copy of the length as *big.Int.
func (l Length) BigInt() (*big.Int, error) {
	if l.indefinite {
		return nil, fmt.Errorf("%w: length is indefinite", ErrDecode)
	}
	if l.length == nil {
		return big.NewInt(0), nil
	}
	return new(big.Int).Set(l.length), nil
}

// Int returns the definite length as an int.
//
// PHP equivalent: Length::expectIntLength().
func (l Length) Int() (int, error) {
	if l.indefinite {
		return 0, fmt.Errorf("%w: length is indefinite, expected a definite length", ErrDecode)
	}
	if l.length == nil {
		return 0, nil
	}
	if !l.length.IsUint64() || l.length.Uint64() > uint64(math.MaxInt) {
		return 0, fmt.Errorf("%w: length %s is too large", ErrDecode, l.length.String())
	}
	return int(l.length.Uint64()), nil
}
