// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package asn1

import (
	"bytes"
	"fmt"
)

// DERData wraps raw pre-encoded DER octets without decoding their inner
// structure, while still validating the outer identifier and length.
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\DERData.
type DERData struct {
	der           []byte
	id            Identifier
	contentOffset int
}

// NewDERData validates and wraps a raw DER-encoded element.
//
// PHP equivalent: DERData::create().
func NewDERData(data []byte) (*DERData, error) {
	id, offset, err := IdentifierFromDER(data, 0)
	if err != nil {
		return nil, err
	}
	if _, err := id.IntTag(); err != nil {
		return nil, err
	}
	_, contentOffset, err := ExpectLengthFromDER(data, offset, -1)
	if err != nil {
		return nil, err
	}
	return &DERData{
		der:           bytes.Clone(data),
		id:            id,
		contentOffset: contentOffset,
	}, nil
}

// TypeClass returns the underlying element's tag class.
func (d *DERData) TypeClass() Class { return d.id.Class() }

// Tag returns the underlying element's tag number.
func (d *DERData) Tag() int {
	t, _ := d.id.IntTag()
	return t
}

// IsConstructed reports whether the underlying element is constructed.
func (d *DERData) IsConstructed() bool { return d.id.IsConstructed() }

// HasIndefiniteLength returns false.
func (d *DERData) HasIndefiniteLength() bool { return false }

// ToDER returns a copy of the raw DER octets.
func (d *DERData) ToDER() ([]byte, error) { return bytes.Clone(d.der), nil }

func (d *DERData) contentDER() ([]byte, error) {
	if d.contentOffset >= len(d.der) {
		return nil, nil
	}
	return bytes.Clone(d.der[d.contentOffset:]), nil
}

// Unspecified wraps d in an Unspecified value.
func (d *DERData) Unspecified() Unspecified { return Unspecified{el: d} }

// Flags represents a fixed-width bitfield stored MSB-first in ASN.1 BIT STRING
// convention (index 0 is the most significant bit of the first octet).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Util\Flags.
type Flags struct {
	width int
	bytes []byte
}

// NewFlags creates a Flags bitfield of the given bit width from an integer mask.
//
// PHP equivalent: Flags::create().
func NewFlags(mask uint64, width int) *Flags {
	if width <= 0 {
		return &Flags{width: 0}
	}
	if width < 64 {
		mask &= (uint64(1) << width) - 1
	}
	lastOctetBits := width % 8
	unusedBits := 0
	if lastOctetBits != 0 {
		unusedBits = 8 - lastOctetBits
	}
	octets := (width + 7) / 8
	buf := make([]byte, octets)
	shifted := mask << unusedBits
	for i := octets - 1; i >= 0; i-- {
		buf[i] = byte(shifted & 0xFF)
		shifted >>= 8
	}
	return &Flags{width: width, bytes: buf}
}

// FlagsFromBitString decodes a NamedBitList BitString into a fixed-width Flags
// bitfield, right-padding shorter bit strings and ignoring surplus trailing bits
// per RFC 5280 section 4.2.1.3.
//
// PHP equivalent: Flags::fromBitString().
func FlagsFromBitString(bs *BitString, width int) *Flags {
	if width <= 0 || bs == nil {
		return &Flags{width: max(0, width)}
	}
	numBits := bs.NumBits()
	data := bs.Bytes()
	unused := bs.UnusedBits()
	needOctets := (width + 7) / 8
	if len(data) > needOctets {
		data = data[:needOctets]
		numBits = needOctets * 8
		unused = 0
	}
	var val uint64
	for _, b := range data {
		val = (val << 8) | uint64(b)
	}
	if unused > 0 {
		val >>= uint(unused)
	}
	if numBits < width {
		val <<= uint(width - numBits)
	} else if numBits > width {
		val >>= uint(numBits - width)
	}
	return NewFlags(val, width)
}

// Test reports whether the bit at index idx (0 is leftmost) is set.
func (f *Flags) Test(idx int) (bool, error) {
	if idx < 0 || idx >= f.width {
		return false, fmt.Errorf("%w: flag index %d out of range [0,%d)", ErrOutOfBounds, idx, f.width)
	}
	oi := idx / 8
	bi := idx % 8
	mask := byte(1 << (7 - bi))
	return (f.bytes[oi] & mask) != 0, nil
}

// Mask returns the flags as an unsigned integer aligned to the LSB of width bits.
func (f *Flags) Mask() uint64 {
	if f == nil || f.width == 0 {
		return 0
	}
	var val uint64
	for _, b := range f.bytes {
		val = (val << 8) | uint64(b)
	}
	if rem := f.width % 8; rem != 0 {
		val >>= uint(8 - rem)
	}
	return val
}

// BitString returns the flags as an ASN.1 BitString (trailing zeroes preserved).
func (f *Flags) BitString() *BitString {
	if f == nil || f.width == 0 {
		return NewBitString(nil, 0)
	}
	unused := uint8(0)
	if rem := f.width % 8; rem != 0 {
		unused = uint8(8 - rem)
	}
	return NewBitString(f.bytes, unused)
}
