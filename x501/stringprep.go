// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

// Package x501 implements ITU-T X.501 Distinguished Names, X.520 attribute
// types and values, RFC 2253 / RFC 4514 DN parsing, and RFC 4518 string
// preparation and matching rules.
//
// PHP equivalent: SpomkyLabs\Pki\X501.
package x501

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
)

// MaxCombiningMarks is the UAX #15 stream-safe cap on consecutive combining
// marks before NFKC normalization (matches PHP StringPreparer::MAX_COMBINING_MARKS).
const MaxCombiningMarks = 30

// Sentinel errors returned by X.501 parsing, preparation, and matching.
var (
	ErrStringPrep       = errors.New("x501: string preparation failed")
	ErrInvalidDN        = errors.New("x501: invalid distinguished name")
	ErrInvalidAttribute = errors.New("x501: invalid attribute")
	ErrNotFound         = errors.New("x501: attribute not found")
)

// IsTranscodeSupported reports whether tag is a supported ASN.1 string type for
// RFC 4518 string preparation.
//
// PHP equivalent: TranscodeStep::isTypeSupported().
func IsTranscodeSupported(tag int) bool {
	switch tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String,
		asn1.TagVisibleString, asn1.TagBMPString, asn1.TagUniversalString,
		asn1.TagT61String:
		return true
	default:
		return false
	}
}

// PrepareString executes the RFC 4518 string preparation pipeline on raw ASN.1
// string octets of the given universal tag.
//
// PHP equivalent: SpomkyLabs\Pki\X501\StringPrep\StringPreparer::prepare().
func PrepareString(tag int, raw []byte, caseFold bool) (string, error) {
	s, err := transcodeToUTF8(tag, raw)
	if err != nil {
		return "", err
	}
	s, err = mapStep(s, caseFold)
	if err != nil {
		return "", err
	}
	if err := assertStreamSafe(s); err != nil {
		return "", err
	}
	s = normalizeStep(s, caseFold)
	if err := prohibitStep(s); err != nil {
		return "", err
	}
	s = insignificantSpaceStep(s)
	return s, nil
}

func transcodeToUTF8(tag int, raw []byte) (string, error) {
	switch tag {
	case asn1.TagUTF8String:
		if !utf8.Valid(raw) {
			return "", fmt.Errorf("%w: invalid UTF-8 string", ErrStringPrep)
		}
		return string(raw), nil
	case asn1.TagPrintableString, asn1.TagIA5String, asn1.TagVisibleString:
		for _, b := range raw {
			if b > 0x7F {
				return "", fmt.Errorf("%w: non-ASCII byte 0x%02x in %s", ErrStringPrep, b, asn1.TagName(tag))
			}
		}
		return string(raw), nil
	case asn1.TagT61String:
		// OpenSSL and upstream read T61String octets as ISO-8859-1.
		var b strings.Builder
		b.Grow(len(raw))
		for _, c := range raw {
			b.WriteRune(rune(c))
		}
		return b.String(), nil
	case asn1.TagBMPString:
		if len(raw)%2 != 0 {
			return "", fmt.Errorf("%w: odd byte count in BMPString", ErrStringPrep)
		}
		var b strings.Builder
		b.Grow(len(raw))
		for i := 0; i < len(raw); i += 2 {
			u := binary.BigEndian.Uint16(raw[i : i+2])
			if u >= 0xD800 && u <= 0xDFFF {
				return "", fmt.Errorf("%w: surrogate code unit U+%04X in BMPString", ErrStringPrep, u)
			}
			b.WriteRune(rune(u))
		}
		return b.String(), nil
	case asn1.TagUniversalString:
		if len(raw)%4 != 0 {
			return "", fmt.Errorf("%w: byte count not divisible by 4 in UniversalString", ErrStringPrep)
		}
		var b strings.Builder
		b.Grow(len(raw))
		for i := 0; i < len(raw); i += 4 {
			u := binary.BigEndian.Uint32(raw[i : i+4])
			if u > 0x10FFFF || (u >= 0xD800 && u <= 0xDFFF) {
				return "", fmt.Errorf("%w: invalid code point U+%04X in UniversalString", ErrStringPrep, u)
			}
			b.WriteRune(rune(u))
		}
		return b.String(), nil
	default:
		return "", fmt.Errorf("%w: unsupported ASN.1 string type %s", ErrStringPrep, asn1.TagName(tag))
	}
}

func mapStep(s string, caseFold bool) (string, error) {
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("%w: input is not valid UTF-8", ErrStringPrep)
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isMappedToSpace(r) {
			b.WriteByte(' ')
			continue
		}
		if isMappedToNothing(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if caseFold {
		out = cases.Fold().String(out)
	}
	return out, nil
}

func isMappedToSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', 0x0085:
		return true
	}
	return unicode.Is(unicode.Zs, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
}

func isMappedToNothing(r rune) bool {
	switch r {
	case 0x00AD, 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x1806, 0x3164, 0xFEFF, 0xFFA0:
		return true
	}
	if (r >= 0x180B && r <= 0x180F) ||
		(r >= 0x200B && r <= 0x200F) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2060 && r <= 0x2064) ||
		(r >= 0x206A && r <= 0x206F) ||
		(r >= 0xFE00 && r <= 0xFE0F) ||
		(r >= 0xFFF9 && r <= 0xFFFC) ||
		(r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)
}

func assertStreamSafe(s string) error {
	run := 0
	for _, r := range s {
		if isCombiningOrUnassigned(r) {
			run++
			if run > MaxCombiningMarks {
				return fmt.Errorf("%w: string carries a run of more than %d combining marks", ErrStringPrep, MaxCombiningMarks)
			}
		} else {
			run = 0
		}
	}
	return nil
}

func isCombiningOrUnassigned(r rune) bool {
	if r == 0xFF9E || r == 0xFF9F {
		return true
	}
	if unicode.Is(unicode.M, r) {
		return true
	}
	return isUnassignedOrNonchar(r)
}

func normalizeStep(s string, caseFold bool) string {
	n := norm.NFKC.String(s)
	if caseFold {
		n = norm.NFKC.String(cases.Fold().String(n))
	}
	return n
}

func prohibitStep(s string) error {
	for _, r := range s {
		if r == unicode.ReplacementChar || unicode.Is(unicode.Co, r) || isUnassignedOrNonchar(r) {
			return fmt.Errorf("%w: string contains prohibited code point U+%04X", ErrStringPrep, r)
		}
	}
	return nil
}

// isUnassignedOrNonchar matches Unicode General Category Cn (unassigned and
// non-character code points).
func isUnassignedOrNonchar(r rune) bool {
	if r < 0 || r > unicode.MaxRune {
		return true
	}
	if (r >= 0xFDD0 && r <= 0xFDEF) || (r&0xFFFF) == 0xFFFE || (r&0xFFFF) == 0xFFFF {
		return true
	}
	// Every assigned code point belongs to one of L, M, N, P, S, Z, or C (minus Cn: Cc, Cf, Cs, Co).
	if unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r) ||
		unicode.IsPunct(r) || unicode.IsSymbol(r) || unicode.IsSpace(r) ||
		unicode.Is(unicode.Z, r) || unicode.Is(unicode.Cc, r) ||
		unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) ||
		unicode.Is(unicode.Co, r) {
		return false
	}
	return true
}

// insignificantSpaceStep implements RFC 4518 section 2.6.1.
func insignificantSpaceStep(s string) string {
	allSpace := true
	for _, r := range s {
		if !unicode.Is(unicode.Zs, r) {
			allSpace = false
			break
		}
	}
	if allSpace {
		return "  "
	}
	trimmed := strings.TrimFunc(s, func(r rune) bool { return unicode.Is(unicode.Zs, r) })
	var b strings.Builder
	b.Grow(len(trimmed) + 4)
	b.WriteByte(' ')
	inSpace := false
	for _, r := range trimmed {
		if unicode.Is(unicode.Zs, r) {
			if !inSpace {
				b.WriteString("  ")
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteRune(r)
	}
	b.WriteByte(' ')
	return b.String()
}
