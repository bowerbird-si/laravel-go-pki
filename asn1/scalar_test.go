package asn1

import (
	"bytes"
	"strings"
	"testing"
)

func TestScalarBoundaries(t *testing.T) {
	for _, tc := range []struct {
		tag byte
		s   string
	}{{23, "0é260101000Z"}, {24, "202é101000000Z"}} {
		if _, err := FromDERExact(append([]byte{tc.tag, byte(len(tc.s))}, tc.s...)); err == nil {
			t.Fatal("date")
		}
	}
	if _, err := RealFromString(strings.Repeat("1", 257)); err == nil {
		t.Fatal("decimal length")
	}
	for _, size := range []int{1024, 1025} {
		if _, err := decodeOIDSubIDs(bytes.Repeat([]byte{1}, size)); (err == nil) != (size == 1024) {
			t.Fatal("OID size")
		}
	}
}

func TestIdentifierContent(t *testing.T) {
	for _, tag := range []byte{6, 13} {
		der := append([]byte{tag, 130, 4, 0}, bytes.Repeat([]byte{1}, 1024)...)
		el, err := FromDERExact(der)
		if err != nil {
			t.Fatal(err)
		}
		want := bytes.Clone(der)
		der[4] = 2
		got, err := el.ToDER()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("round trip: %v", err)
		}
		text := strings.Repeat(".1", 1023)
		if tag == 6 {
			text = "0.1" + text
		} else {
			text = "1" + text
		}
		if el.Element().(*ObjectIdentifier).OID() != text {
			t.Fatal("dotted notation")
		}
	}
}
