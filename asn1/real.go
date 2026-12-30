// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package asn1

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strings"
)

// Constants matching PHP Real.
const (
	RealInfExponent = 2047
	RealExpBias     = -1023
)

var (
	reRealPHPExp = regexp.MustCompile(`^(?P<ms>[+\-])?(?P<m>\d+|(?:\d*\.\d+|\d+\.\d*))[eE](?P<es>[+\-])?(?P<e>\d+)$`)
	reRealNR3    = regexp.MustCompile(`^(?P<ms>[+\-])?(?P<m>(?:\d+[.,]\d*)|(?:\d*[.,]\d+))[Ee](?P<es>[+\-])?(?P<e>\d+)$`)
	reRealNR2    = regexp.MustCompile(`^\s*(?P<s>[+\-])?(?P<d>(?:\d+[.,]\d*)|(?:\d*[.,]\d+))$`)
	reRealNR1    = regexp.MustCompile(`^\s*(?P<s>[+\-])?(?P<i>\d+)$`)
)

// Real represents an ASN.1 REAL element (X.690 section 8.5).
//
// PHP equivalent: SpomkyLabs\Pki\ASN1\Type\Primitive\Real.
type Real struct {
	mantissa      *big.Int
	exponent      *big.Int
	base          int
	strictDER     bool
	binaryContent []byte
	special       *bool
}

// NewReal creates a REAL element with the given mantissa, exponent, and base (2 or 10).
//
// PHP equivalent: Real::create().
func NewReal(mantissa, exponent *big.Int, base int) (*Real, error) {
	if base != 2 && base != 10 {
		return nil, fmt.Errorf("%w: REAL base must be 2 or 10", ErrInvalidValue)
	}
	m := big.NewInt(0)
	if mantissa != nil {
		m.Set(mantissa)
	}
	e := big.NewInt(0)
	if exponent != nil {
		e.Set(exponent)
	}
	return &Real{
		mantissa:  m,
		exponent:  e,
		base:      base,
		strictDER: true,
	}, nil
}

// RealFromFloat creates a base-2 REAL from a float64.
//
// PHP equivalent: Real::fromFloat().
func RealFromFloat(f float64) (*Real, error) {
	if math.IsNaN(f) {
		return nil, fmt.Errorf("%w: NaN values not supported", ErrInvalidValue)
	}
	if math.IsInf(f, 1) {
		t := true
		return &Real{mantissa: big.NewInt(1), exponent: big.NewInt(RealInfExponent), base: 2, strictDER: true, special: &t}, nil
	}
	if math.IsInf(f, -1) {
		t := true
		return &Real{mantissa: big.NewInt(-1), exponent: big.NewInt(RealInfExponent), base: 2, strictDER: true, special: &t}, nil
	}
	m, e := parseIEEE754Float64(f)
	return &Real{mantissa: m, exponent: e, base: 2, strictDER: true}, nil
}

// RealFromString creates a base-10 REAL from a decimal string (NR1, NR2, NR3,
// or scientific notation).
//
// PHP equivalent: Real::fromString().
func RealFromString(s string) (*Real, error) {
	m, e, err := parseRealString(s)
	if err != nil {
		return nil, err
	}
	f := false
	return &Real{
		mantissa:  m,
		exponent:  e,
		base:      10,
		strictDER: true,
		special:   &f,
	}, nil
}

// TypeClass returns ClassUniversal.
func (r *Real) TypeClass() Class { return ClassUniversal }

// Tag returns TagReal.
func (r *Real) Tag() int { return TagReal }

// IsConstructed returns false.
func (r *Real) IsConstructed() bool { return false }

// HasIndefiniteLength returns false.
func (r *Real) HasIndefiniteLength() bool { return false }

// WithStrictDER returns a copy with strict DER encoding enabled or disabled.
func (r *Real) WithStrictDER(strict bool) (*Real, error) {
	m, e, err := r.numbers()
	if err != nil {
		return nil, err
	}
	cp := *r
	cp.mantissa = new(big.Int).Set(m)
	cp.exponent = new(big.Int).Set(e)
	cp.strictDER = strict
	cp.binaryContent = nil
	return &cp, nil
}

// Base returns 2 or 10.
func (r *Real) Base() int { return r.base }

// Mantissa returns a copy of the mantissa.
func (r *Real) Mantissa() (*big.Int, error) {
	m, _, err := r.numbers()
	if err != nil {
		return nil, err
	}
	return new(big.Int).Set(m), nil
}

// Exponent returns a copy of the exponent.
func (r *Real) Exponent() (*big.Int, error) {
	_, e, err := r.numbers()
	if err != nil {
		return nil, err
	}
	return new(big.Int).Set(e), nil
}

// Float64 converts r to a float64.
func (r *Real) Float64() (float64, error) {
	if r.isSpecial() {
		m, _, err := r.numbers()
		if err != nil {
			return 0, err
		}
		if m.Sign() < 0 {
			return math.Inf(-1), nil
		}
		return math.Inf(1), nil
	}
	m, e, err := r.numbers()
	if err != nil {
		return 0, err
	}
	mf, _ := new(big.Float).SetInt(m).Float64()
	if !e.IsInt64() {
		return 0, fmt.Errorf("%w: REAL exponent overflows int64", ErrDecode)
	}
	return mf * math.Pow(float64(r.base), float64(e.Int64())), nil
}

// NR3 formats r in X.690 DER NR3 decimal representation.
func (r *Real) NR3() (string, error) {
	var m, e *big.Int
	if r.base == 2 {
		fv, err := r.Float64()
		if err != nil {
			return "", err
		}
		m, e, err = parseRealString(fmt.Sprintf("%.15E", fv))
		if err != nil {
			return "", err
		}
	} else {
		var err error
		m, e, err = r.numbers()
		if err != nil {
			return "", err
		}
		m = new(big.Int).Set(m)
		e = new(big.Int).Set(e)
	}
	digits := m.String()
	if m.Sign() != 0 {
		trimmed := strings.TrimRight(digits, "0")
		e.Add(e, big.NewInt(int64(len(digits)-len(trimmed))))
		digits = trimmed
	}
	es := ""
	switch e.Sign() {
	case 0:
		es = "+"
	case -1:
		es = "-"
	}
	eAbs := new(big.Int).Abs(e)
	return fmt.Sprintf("%s.E%s%s", digits, es, eAbs.String()), nil
}

func (r *Real) isSpecial() bool {
	if r.special != nil {
		return *r.special
	}
	if r.exponent != nil && r.exponent.Cmp(big.NewInt(RealInfExponent)) == 0 {
		return true
	}
	return false
}

func (r *Real) numbers() (*big.Int, *big.Int, error) {
	if r.mantissa != nil && r.exponent != nil {
		return r.mantissa, r.exponent, nil
	}
	m, e, err := convertBinaryReal(r.binaryContent)
	if err != nil {
		return nil, nil, err
	}
	r.mantissa = m
	r.exponent = e
	return m, e, nil
}

func (r *Real) contentDER() ([]byte, error) {
	if r.binaryContent != nil {
		return bytes.Clone(r.binaryContent), nil
	}
	if r.isSpecial() {
		m, _, err := r.numbers()
		if err != nil {
			return nil, err
		}
		switch m.Int64() {
		case 1:
			return []byte{0x40}, nil
		case -1:
			return []byte{0x41}, nil
		default:
			return nil, fmt.Errorf("%w: invalid special REAL value", ErrInvalidValue)
		}
	}
	m, e, err := r.numbers()
	if err != nil {
		return nil, err
	}
	if m.Sign() == 0 {
		return nil, nil
	}
	if r.base == 10 {
		nr3, err := r.NR3()
		if err != nil {
			return nil, err
		}
		out := make([]byte, 1+len(nr3))
		out[0] = 0x03
		copy(out[1:], nr3)
		return out, nil
	}
	return r.encodeBinary(m, e)
}

func (r *Real) encodeBinary(origM, origE *big.Int) ([]byte, error) {
	base := 2
	sign := origM.Sign()
	m := new(big.Int).Abs(origM)
	eSign := origE.Sign()
	eAbs := new(big.Int).Abs(origE)
	if !r.strictDER {
		rem := new(big.Int)
		q, _ := new(big.Int).QuoRem(eAbs, big.NewInt(4), rem)
		if rem.Sign() == 0 {
			base = 16
			eAbs = q
		} else {
			q, _ = new(big.Int).QuoRem(eAbs, big.NewInt(3), rem)
			if rem.Sign() == 0 {
				base = 8
				eAbs = q
			}
		}
	}
	e := new(big.Int).Set(eAbs)
	if eSign < 0 {
		e.Neg(e)
	}

	b := byte(0x80)
	if sign < 0 {
		b |= 0x40
	}
	digitBits := 1
	switch base {
	case 8:
		b |= 0x10
		digitBits = 3
	case 16:
		b |= 0x20
		digitBits = 4
	}
	tz := trailingZeroBitsBig(m)
	digits := tz / digitBits
	if digits > 0 {
		m.Rsh(m, uint(digits*digitBits))
		e.Add(e, big.NewInt(int64(digits)))
	}
	scale := 0
	for m.Sign() > 0 && m.Bit(0) == 0 {
		m.Rsh(m, 1)
		scale++
	}
	b |= byte((scale & 0x03) << 2)
	expBytes := bigIntToSignedOctets(e)
	if len(expBytes) > 0xFF {
		return nil, fmt.Errorf("%w: REAL exponent encoding is too long", ErrInvalidValue)
	}
	var out []byte
	if len(expBytes) <= 3 {
		b |= byte((len(expBytes) - 1) & 0x03)
		out = append(out, b)
	} else {
		b |= 0x03
		out = append(out, b, byte(len(expBytes)))
	}
	out = append(out, expBytes...)
	out = append(out, m.Bytes()...)
	return out, nil
}

// ToDER encodes r as DER.
func (r *Real) ToDER() ([]byte, error) { return encodeElementDER(r) }

// Unspecified wraps r in an Unspecified value.
func (r *Real) Unspecified() Unspecified { return Unspecified{el: r} }

func decodeReal(data []byte, idx int) (*Real, int, error) {
	l, next, err := ExpectLengthFromDER(data, idx, -1)
	if err != nil {
		return nil, idx, err
	}
	n, err := l.Int()
	if err != nil {
		return nil, idx, err
	}
	if n == 0 {
		f := false
		return &Real{mantissa: big.NewInt(0), exponent: big.NewInt(0), base: 10, strictDER: true, special: &f}, next, nil
	}
	raw := data[next : next+n]
	first := raw[0]
	var obj *Real
	switch {
	case (first & 0x80) != 0:
		if _, _, _, _, _, err := binaryRealLayout(raw); err != nil {
			return nil, idx, err
		}
		f := false
		obj = &Real{
			base:          2,
			strictDER:     true,
			binaryContent: bytes.Clone(raw),
			special:       &f,
		}
	case (first >> 6) == 0x00:
		nr := first & 0x3F
		if nr != 1 && nr != 2 && nr != 3 {
			return nil, idx, fmt.Errorf("%w: unsupported REAL decimal encoding form", ErrDecode)
		}
		obj, err = RealFromString(string(raw[1:]))
		if err != nil {
			return nil, idx, fmt.Errorf("%w: %v", ErrDecode, err)
		}
	default:
		if len(raw) != 1 {
			return nil, idx, fmt.Errorf("%w: SpecialRealValue must have one content octet", ErrDecode)
		}
		switch first {
		case 0x40:
			obj, _ = RealFromFloat(math.Inf(1))
		case 0x41:
			obj, _ = RealFromFloat(math.Inf(-1))
		default:
			return nil, idx, fmt.Errorf("%w: invalid SpecialRealValue encoding", ErrDecode)
		}
	}
	return obj, next + n, nil
}

func binaryRealLayout(raw []byte) (neg bool, base, scale, expOffset, expLen int, err error) {
	first := raw[0]
	neg = (first & 0x40) != 0
	switch (first >> 4) & 0x03 {
	case 0b00:
		base = 2
	case 0b01:
		base = 8
	case 0b10:
		base = 16
	default:
		return false, 0, 0, 0, 0, fmt.Errorf("%w: reserved REAL binary encoding base not supported", ErrDecode)
	}
	scale = int((first >> 2) & 0x03)
	expOffset = 1
	expLen = int(first&0x03) + 1
	if expLen > 3 {
		if len(raw) < 2 {
			return false, 0, 0, 0, 0, fmt.Errorf("%w: unexpected end of data while decoding REAL exponent length", ErrDecode)
		}
		expLen = int(raw[1])
		expOffset = 2
	}
	if expLen == 0 {
		return false, 0, 0, 0, 0, fmt.Errorf("%w: REAL exponent must have at least one octet", ErrDecode)
	}
	if len(raw) < expOffset+expLen {
		return false, 0, 0, 0, 0, fmt.Errorf("%w: unexpected end of data while decoding REAL exponent", ErrDecode)
	}
	if len(raw) <= expOffset+expLen {
		return false, 0, 0, 0, 0, fmt.Errorf("%w: unexpected end of data while decoding REAL mantissa", ErrDecode)
	}
	return neg, base, scale, expOffset, expLen, nil
}

func convertBinaryReal(raw []byte) (*big.Int, *big.Int, error) {
	neg, base, scale, expOffset, expLen, err := binaryRealLayout(raw)
	if err != nil {
		return nil, nil, err
	}
	exp := signedOctetsToBigInt(raw[expOffset : expOffset+expLen])
	if base == 8 {
		exp.Mul(exp, big.NewInt(3))
	} else if base == 16 {
		exp.Mul(exp, big.NewInt(4))
	}
	n := new(big.Int).SetBytes(raw[expOffset+expLen:])
	if scale > 0 {
		n.Lsh(n, uint(scale))
	}
	if neg {
		n.Neg(n)
	}
	return n, exp, nil
}

func trailingZeroBitsBig(n *big.Int) int {
	if n.Sign() <= 0 {
		return 0
	}
	b := n.Bytes()
	zeroOctets := 0
	for i := len(b) - 1; i >= 0 && b[i] == 0; i-- {
		zeroOctets++
	}
	last := b[len(b)-1-zeroOctets]
	bits := 0
	for (last & 0x01) == 0 {
		last >>= 1
		bits++
	}
	return zeroOctets*8 + bits
}

func parseIEEE754Float64(f float64) (*big.Int, *big.Int) {
	bits := math.Float64bits(f)
	neg := (bits >> 63) != 0
	exp := int64((bits>>52)&0x7FF) + RealExpBias
	man := bits & 0xFFFFFFFFFFFFF
	if exp == RealExpBias && man == 0 {
		return big.NewInt(0), big.NewInt(0)
	}
	if exp == RealExpBias {
		exp++
	} else {
		man |= 1 << 52
	}
	last := uint(0)
	for ((man>>last)&1) == 0 && last != 52 {
		last++
	}
	bitsForFraction := int64(52 - last)
	man >>= last
	exp -= bitsForFraction
	m := new(big.Int).SetUint64(man)
	if neg {
		m.Neg(m)
	}
	return m, big.NewInt(exp)
}

func parseRealString(s string) (*big.Int, *big.Int, error) {
	if len(s) > 256 {
		return nil, nil, fmt.Errorf("%w: decimal REAL exceeds 256 bytes", ErrInvalidValue)
	}
	var m, e *big.Int
	if match := reRealPHPExp.FindStringSubmatch(s); match != nil {
		m, e = parseNamedExp(match, reRealPHPExp)
	} else if match := reRealNR3.FindStringSubmatch(s); match != nil {
		m, e = parseNamedNR3(match, reRealNR3)
	} else if match := reRealNR2.FindStringSubmatch(s); match != nil {
		m, e = parseNamedNR2(match, reRealNR2)
	} else if match := reRealNR1.FindStringSubmatch(s); match != nil {
		m, e = parseNamedNR1(match, reRealNR1)
	} else {
		return nil, nil, fmt.Errorf("%w: %q could not be parsed to REAL", ErrInvalidValue, s)
	}
	digits := m.String()
	trimmed := strings.TrimRight(digits, "0")
	if trimmed == "" || trimmed == "-" {
		return big.NewInt(0), e, nil
	}
	if removed := len(digits) - len(trimmed); removed > 0 {
		m, _ = new(big.Int).SetString(trimmed, 10)
		e = new(big.Int).Add(e, big.NewInt(int64(removed)))
	}
	return m, e, nil
}

func groupVal(match []string, re *regexp.Regexp, name string) string {
	idx := re.SubexpIndex(name)
	if idx < 0 || idx >= len(match) {
		return ""
	}
	return match[idx]
}

func parseNamedExp(match []string, re *regexp.Regexp) (*big.Int, *big.Int) {
	ms := int64(1)
	if groupVal(match, re, "ms") == "-" {
		ms = -1
	}
	parts := strings.Split(groupVal(match, re, "m"), ".")
	intPart := strings.TrimLeft(parts[0], "0")
	es := int64(1)
	if groupVal(match, re, "es") == "-" {
		es = -1
	}
	e, _ := new(big.Int).SetString(groupVal(match, re, "e"), 10)
	e.Mul(e, big.NewInt(es))
	if len(parts) == 2 {
		frac := strings.TrimRight(parts[1], "0")
		e.Sub(e, big.NewInt(int64(len(frac))))
		intPart += frac
	}
	if intPart == "" {
		intPart = "0"
	}
	m, _ := new(big.Int).SetString(intPart, 10)
	m.Mul(m, big.NewInt(ms))
	return m, e
}

func parseNamedNR3(match []string, re *regexp.Regexp) (*big.Int, *big.Int) {
	ms := int64(1)
	if groupVal(match, re, "ms") == "-" {
		ms = -1
	}
	rawM := strings.ReplaceAll(groupVal(match, re, "m"), ",", ".")
	parts := strings.SplitN(rawM, ".", 2)
	intPart := strings.TrimLeft(parts[0], "0")
	frac := strings.TrimRight(parts[1], "0")
	es := int64(1)
	if groupVal(match, re, "es") == "-" {
		es = -1
	}
	e, _ := new(big.Int).SetString(groupVal(match, re, "e"), 10)
	e.Mul(e, big.NewInt(es))
	e.Sub(e, big.NewInt(int64(len(frac))))
	intPart += frac
	if intPart == "" {
		intPart = "0"
	}
	m, _ := new(big.Int).SetString(intPart, 10)
	m.Mul(m, big.NewInt(ms))
	return m, e
}

func parseNamedNR2(match []string, re *regexp.Regexp) (*big.Int, *big.Int) {
	sign := int64(1)
	if groupVal(match, re, "s") == "-" {
		sign = -1
	}
	rawD := strings.ReplaceAll(groupVal(match, re, "d"), ",", ".")
	parts := strings.SplitN(rawD, ".", 2)
	intPart := strings.TrimLeft(parts[0], "0")
	frac := strings.TrimRight(parts[1], "0")
	e := big.NewInt(-int64(len(frac)))
	intPart += frac
	if intPart == "" {
		intPart = "0"
	}
	m, _ := new(big.Int).SetString(intPart, 10)
	m.Mul(m, big.NewInt(sign))
	return m, e
}

func parseNamedNR1(match []string, re *regexp.Regexp) (*big.Int, *big.Int) {
	sign := int64(1)
	if groupVal(match, re, "s") == "-" {
		sign = -1
	}
	intPart := strings.TrimLeft(groupVal(match, re, "i"), "0")
	if intPart == "" {
		intPart = "0"
	}
	m, _ := new(big.Int).SetString(intPart, 10)
	m.Mul(m, big.NewInt(sign))
	return m, big.NewInt(0)
}
