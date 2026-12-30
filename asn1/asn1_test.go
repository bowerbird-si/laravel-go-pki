package asn1

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"testing"
	"time"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

func TestIdentifierRoundTripAndRejects(t *testing.T) {
	// Short form
	id := NewIdentifier(ClassContextSpecific, true, 3)
	der := id.ToDER()
	if !bytes.Equal(der, []byte{0xA3}) {
		t.Fatalf("short form = %x, want a3", der)
	}
	dec, next, err := IdentifierFromDER(der, 0)
	if err != nil || next != 1 || dec.Tag() != 3 || !dec.IsContextSpecific() || !dec.IsConstructed() {
		t.Fatalf("decode short failed: %+v, next=%d, err=%v", dec, next, err)
	}

	// Long form tag 31 -> 1F 1F
	id31 := NewIdentifier(ClassApplication, false, 31)
	der31 := id31.ToDER()
	if !bytes.Equal(der31, []byte{0x5F, 0x1F}) {
		t.Fatalf("long form 31 = %x, want 5f1f", der31)
	}
	dec31, next, err := IdentifierFromDER(der31, 0)
	if err != nil || next != 2 || dec31.Tag() != 31 {
		t.Fatalf("decode long 31 failed: %+v, err=%v", dec31, err)
	}

	// Reject non-minimal long form (< 31)
	if _, _, err := IdentifierFromDER([]byte{0x1F, 0x1E}, 0); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for non-minimal tag, got %v", err)
	}
	// Reject leading 0x80
	if _, _, err := IdentifierFromDER([]byte{0x1F, 0x80, 0x1F}, 0); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for leading zero octet, got %v", err)
	}
	// Reject > 9 base-128 octets
	longTag := append([]byte{0x1F}, bytes.Repeat([]byte{0x81}, 10)...)
	longTag = append(longTag, 0x01)
	if _, _, err := IdentifierFromDER(longTag, 0); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for overlong base-128 tag, got %v", err)
	}
}

func TestLengthRoundTripAndRejects(t *testing.T) {
	for _, n := range []uint64{0, 1, 127, 128, 255, 256, 65535, 65536} {
		l := NewLength(n, false)
		der, err := l.ToDER()
		if err != nil {
			t.Fatalf("ToDER(%d): %v", n, err)
		}
		dec, next, err := LengthFromDER(der, 0)
		if err != nil || next != len(der) {
			t.Fatalf("LengthFromDER(%d): %v", n, err)
		}
		got, err := dec.Int()
		if err != nil || uint64(got) != n {
			t.Fatalf("got %d, want %d (err=%v)", got, n, err)
		}
	}

	// Reject non-minimal long form length < 128
	if _, _, err := LengthFromDER([]byte{0x81, 0x7F}, 0); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for non-minimal length, got %v", err)
	}
	// Reject leading zero in long form length
	if _, _, err := LengthFromDER([]byte{0x82, 0x00, 0x80}, 0); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for leading zero length, got %v", err)
	}
	// Reject 0xFF reserved length
	if _, _, err := LengthFromDER([]byte{0xFF}, 0); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for 0xFF length, got %v", err)
	}
}

func TestPrimitivesRoundTripAndStrictDER(t *testing.T) {
	// Boolean
	bt, _ := NewBoolean(true).ToDER()
	if !bytes.Equal(bt, []byte{0x01, 0x01, 0xFF}) {
		t.Fatalf("boolean true = %x", bt)
	}
	if _, err := FromDERExact([]byte{0x01, 0x01, 0x01}); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for non-0xFF boolean true, got %v", err)
	}
	// Reject constructed primitive-only boolean (0x21)
	if _, err := FromDERExact([]byte{0x21, 0x01, 0xFF}); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for constructed boolean, got %v", err)
	}

	// Integer values including boundary values
	intCases := []struct {
		val int64
		hex string
	}{
		{0, "020100"},
		{1, "020101"},
		{127, "02017f"},
		{128, "02020080"},
		{256, "02020100"},
		{-1, "0201ff"},
		{-128, "020180"},
		{-129, "0202ff7f"},
		{-256, "0202ff00"},
		{-32768, "02028000"},
		{-32769, "0203ff7fff"},
	}
	for _, tc := range intCases {
		el := NewInteger(tc.val)
		der, err := el.ToDER()
		if err != nil {
			t.Fatalf("int %d ToDER: %v", tc.val, err)
		}
		if hex.EncodeToString(der) != tc.hex {
			t.Fatalf("int %d = %x, want %s", tc.val, der, tc.hex)
		}
		u, err := FromDERExact(der)
		if err != nil {
			t.Fatalf("int %d decode: %v", tc.val, err)
		}
		iv, err := u.AsInteger()
		if err != nil {
			t.Fatalf("int %d AsInteger: %v", tc.val, err)
		}
		got, err := iv.Int64()
		if err != nil || got != tc.val {
			t.Fatalf("int got %d, want %d (err=%v)", got, tc.val, err)
		}
	}

	// Reject non-minimal integer encodings
	for _, bad := range []string{"0200", "02020001", "0202ff80", "220101"} {
		if _, err := FromDERExact(mustHex(t, bad)); !errors.Is(err, ErrDecode) {
			t.Fatalf("expected ErrDecode for %s, got %v", bad, err)
		}
	}

	// BitString
	bs := NewBitString([]byte{0xA0}, 4)
	bsDER, err := bs.ToDER()
	if err != nil || !bytes.Equal(bsDER, []byte{0x03, 0x02, 0x04, 0xA0}) {
		t.Fatalf("bitstring DER = %x, err=%v", bsDER, err)
	}
	if b0, err := bs.TestBit(0); err != nil || !b0 {
		t.Fatalf("bit 0 want true, got %v (%v)", b0, err)
	}
	if _, err := bs.TestBit(4); !errors.Is(err, ErrOutOfBounds) {
		t.Fatalf("expected ErrOutOfBounds for unused bit, got %v", err)
	}
	trimmed := NewBitString([]byte{0x80, 0x00}, 0).WithoutTrailingZeroes()
	if trimmed.NumBits() != 1 || trimmed.UnusedBits() != 7 {
		t.Fatalf("trimmed = %d bits, %d unused", trimmed.NumBits(), trimmed.UnusedBits())
	}
	// Reject non-zero padding bits
	if _, err := FromDERExact([]byte{0x03, 0x02, 0x04, 0xA1}); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for non-zero padding bits, got %v", err)
	}
	// Reject empty bitstring with unused bits > 0
	if _, err := FromDERExact([]byte{0x03, 0x01, 0x01}); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for empty bitstring with unused bits, got %v", err)
	}

	// ObjectIdentifier
	oid, err := NewObjectIdentifier("1.2.840.113549.1.1.11")
	if err != nil {
		t.Fatalf("NewObjectIdentifier: %v", err)
	}
	oidDER, err := oid.ToDER()
	if err != nil {
		t.Fatalf("OID ToDER: %v", err)
	}
	if hex.EncodeToString(oidDER) != "06092a864886f70d01010b" {
		t.Fatalf("OID DER = %x", oidDER)
	}
	uOID, err := FromDERExact(oidDER)
	if err != nil {
		t.Fatalf("OID decode: %v", err)
	}
	decOID, err := uOID.AsObjectIdentifier()
	if err != nil || decOID.OID() != "1.2.840.113549.1.1.11" {
		t.Fatalf("decoded OID = %v, err=%v", decOID, err)
	}
	// Reject empty OID and leading 0x80
	if _, err := FromDERExact([]byte{0x06, 0x00}); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for empty OID, got %v", err)
	}
	if _, err := FromDERExact([]byte{0x06, 0x02, 0x80, 0x01}); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for leading 0x80 in OID, got %v", err)
	}
}

func TestTimeEncodingAndPivot(t *testing.T) {
	// UTCTime RFC 5280 pivot: 50 -> 1950, 49 -> 2049
	u50, err := FromDERExact(append([]byte{0x17, 0x0d}, []byte("500101000000Z")...))
	if err != nil {
		t.Fatalf("decode UTCTime 50: %v", err)
	}
	t50, _ := u50.AsUTCTime()
	if t50.Time().Year() != 1950 {
		t.Fatalf("year = %d, want 1950", t50.Time().Year())
	}

	u49, err := FromDERExact(append([]byte{0x17, 0x0d}, []byte("491231235959Z")...))
	if err != nil {
		t.Fatalf("decode UTCTime 49: %v", err)
	}
	t49, _ := u49.AsUTCTime()
	if t49.Time().Year() != 2049 {
		t.Fatalf("year = %d, want 2049", t49.Time().Year())
	}

	// Reject calendar rollover (month 13, Feb 30)
	if _, err := FromDERExact(append([]byte{0x17, 0x0d}, []byte("260230000000Z")...)); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for Feb 30, got %v", err)
	}

	// GeneralizedTime with fractional seconds
	gt := NewGeneralizedTime(time.Date(2051, 3, 4, 5, 6, 7, 123000000, time.UTC))
	gtDER, err := gt.ToDER()
	if err != nil {
		t.Fatalf("GeneralizedTime ToDER: %v", err)
	}
	if string(gtDER[2:]) != "20510304050607.123Z" {
		t.Fatalf("GeneralizedTime DER content = %q", string(gtDER[2:]))
	}
	// Reject trailing zero in fractional seconds
	if _, err := FromDERExact(append([]byte{0x18, 0x13}, []byte("20510304050607.120Z")...)); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for trailing zero frac, got %v", err)
	}
}

func TestStringsValidationAndConstructed(t *testing.T) {
	if _, err := NewPrintableString("bad]char"); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("expected ErrInvalidValue for ']' in PrintableString, got %v", err)
	}
	if _, err := NewBMPString([]byte{0xD8, 0x00}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("expected ErrInvalidValue for BMP surrogate, got %v", err)
	}
	if _, err := NewUniversalString([]byte{0x00, 0x11, 0x00, 0x00}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("expected ErrInvalidValue for out-of-range UniversalString, got %v", err)
	}

	// Constructed OCTET STRING (definite length)
	definiteConstructed := []byte{0x24, 0x0a, 0x04, 0x03, 'A', 'B', 'C', 0x04, 0x03, 'D', 'E', 'F'}
	u, err := FromDERExact(definiteConstructed)
	if err != nil {
		t.Fatalf("decode constructed string: %v", err)
	}
	str, err := u.AsString()
	if err != nil || str.String() != "ABCDEF" {
		t.Fatalf("constructed string = %q, err=%v", str, err)
	}

	// BER indefinite-length encodings (0x80) must be rejected across all DER decoders.
	indefSeq := []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00}
	indefStr := []byte{0x24, 0x80, 0x04, 0x03, 'A', 'B', 'C', 0x00, 0x00}
	for _, raw := range [][]byte{indefSeq, indefStr} {
		if _, _, err := FromDER(raw); !errors.Is(err, ErrDecode) {
			t.Fatalf("expected ErrDecode from FromDER on indefinite length %x, got %v", raw, err)
		}
		if _, err := FromDERExact(raw); !errors.Is(err, ErrDecode) {
			t.Fatalf("expected ErrDecode from FromDERExact on indefinite length %x, got %v", raw, err)
		}
		if _, err := ExplodeDER(raw); !errors.Is(err, ErrDecode) {
			t.Fatalf("expected ErrDecode from ExplodeDER on indefinite length %x, got %v", raw, err)
		}
	}
	if _, _, err := LengthFromDER([]byte{0x80}, 0); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode from LengthFromDER(0x80), got %v", err)
	}
}

func TestSequenceSetTaggedAndLimits(t *testing.T) {
	seq := NewSequence(
		NewExplicitlyTagged(0, NewInteger(2)),
		NewImplicitlyTagged(1, NewOctetString([]byte{0xAA, 0xBB})),
	)
	der, err := seq.ToDER()
	if err != nil {
		t.Fatalf("seq ToDER: %v", err)
	}
	u, err := FromDERExact(der)
	if err != nil {
		t.Fatalf("seq decode: %v", err)
	}
	dseq, err := u.AsSequence()
	if err != nil || dseq.Len() != 2 {
		t.Fatalf("AsSequence: %v", err)
	}
	if err := dseq.AssertTaggedFields("Test", 0, 0, 1); err != nil {
		t.Fatalf("AssertTaggedFields: %v", err)
	}
	t0, err := dseq.GetTagged(0)
	if err != nil {
		t.Fatalf("GetTagged(0): %v", err)
	}
	exp, err := t0.Explicit()
	if err != nil {
		t.Fatalf("Explicit: %v", err)
	}
	iv, err := exp.AsInteger()
	if err != nil || iv.String() != "2" {
		t.Fatalf("explicit int = %v, err=%v", iv, err)
	}
	t1, err := dseq.GetTagged(1)
	if err != nil {
		t.Fatalf("GetTagged(1): %v", err)
	}
	imp, err := t1.Implicit(TagOctetString)
	if err != nil {
		t.Fatalf("Implicit: %v", err)
	}
	osv, err := imp.AsOctetString()
	if err != nil || !bytes.Equal(osv.Bytes(), []byte{0xAA, 0xBB}) {
		t.Fatalf("implicit octet = %v, err=%v", osv, err)
	}

	// Set sorting (SET OF)
	set := NewSet(NewInteger(2), NewInteger(1))
	sorted, err := set.SortedSetOf()
	if err != nil {
		t.Fatalf("SortedSetOf: %v", err)
	}
	first, _ := sorted.At(0)
	fi, _ := first.AsInteger()
	if fi.String() != "1" {
		t.Fatalf("first after SortedSetOf = %s, want 1", fi.String())
	}

	// Nesting depth limit
	var deep Element = NewNull()
	for range 70 {
		deep = NewSequence(deep)
	}
	deepDER, err := deep.ToDER()
	if err != nil {
		t.Fatalf("deep ToDER: %v", err)
	}
	if _, err := FromDERExact(deepDER); !errors.Is(err, ErrDepthLimit) {
		t.Fatalf("expected ErrDepthLimit, got %v", err)
	}

	// Element count limit
	elems := make([]Element, 20)
	for i := range elems {
		elems[i] = NewInteger(int64(i))
	}
	manyDER, _ := NewSequence(elems...).ToDER()
	if _, err := FromDERExactWithLimits(manyDER, Limits{MaxElements: 10}); !errors.Is(err, ErrElementLimit) {
		t.Fatalf("expected ErrElementLimit, got %v", err)
	}
}

func TestRealRoundTrip(t *testing.T) {
	r, err := RealFromFloat(3.14)
	if err != nil {
		t.Fatalf("RealFromFloat: %v", err)
	}
	der, err := r.ToDER()
	if err != nil {
		t.Fatalf("Real ToDER: %v", err)
	}
	u, err := FromDERExact(der)
	if err != nil {
		t.Fatalf("Real decode: %v", err)
	}
	dr, err := u.AsReal()
	if err != nil {
		t.Fatalf("AsReal: %v", err)
	}
	fv, err := dr.Float64()
	if err != nil || math.Abs(fv-3.14) > 1e-12 {
		t.Fatalf("Real float = %v, err=%v", fv, err)
	}

	// Decimal NR3
	rd, err := RealFromString("123.4500")
	if err != nil {
		t.Fatalf("RealFromString: %v", err)
	}
	nr3, err := rd.NR3()
	if err != nil || nr3 != "12345.E-2" {
		t.Fatalf("NR3 = %q, err=%v", nr3, err)
	}
	rdDER, err := rd.ToDER()
	if err != nil {
		t.Fatalf("Real decimal ToDER: %v", err)
	}
	u2, err := FromDERExact(rdDER)
	if err != nil {
		t.Fatalf("Real decimal decode: %v", err)
	}
	dr2, _ := u2.AsReal()
	m2, _ := dr2.Mantissa()
	e2, _ := dr2.Exponent()
	if m2.Cmp(big.NewInt(12345)) != 0 || e2.Cmp(big.NewInt(-2)) != 0 {
		t.Fatalf("decoded decimal real = %v * 10^%v", m2, e2)
	}

	// Special values (+INF, -INF)
	rInf, _ := RealFromFloat(math.Inf(1))
	infDER, _ := rInf.ToDER()
	if !bytes.Equal(infDER, []byte{0x09, 0x01, 0x40}) {
		t.Fatalf("+INF DER = %x", infDER)
	}
	uInf, err := FromDERExact(infDER)
	if err != nil {
		t.Fatalf("decode +INF: %v", err)
	}
	dInf, _ := uInf.AsReal()
	fvInf, _ := dInf.Float64()
	if !math.IsInf(fvInf, 1) {
		t.Fatalf("decoded +INF = %v", fvInf)
	}
}

func TestDecodeLimitsIndependently(t *testing.T) {
	// SEQUENCE { SEQUENCE { NULL } }
	der := []byte{0x30, 4, 0x30, 2, 5, 0}
	for _, tc := range []struct {
		limits Limits
		want   error
	}{
		{Limits{MaxNestingDepth: 2}, ErrDepthLimit},
		{Limits{MaxElements: 2}, ErrElementLimit},
		{Limits{MaxLength: 5}, ErrLengthLimit},
		{Limits{MaxNestingDepth: 3, MaxElements: 3, MaxLength: 6}, nil},
		{Limits{MaxNestingDepth: -1, MaxElements: -1, MaxLength: -1}, nil},
		{Limits{MaxNestingDepth: math.MaxInt, MaxElements: math.MaxInt, MaxLength: math.MaxInt}, nil},
	} {
		if _, err := FromDERExactWithLimits(der, tc.limits); !errors.Is(err, tc.want) {
			t.Errorf("limits %+v: got %v, want %v", tc.limits, err, tc.want)
		}
	}
}
