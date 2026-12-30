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
