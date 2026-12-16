// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package x501

import (
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
)

const dnSpecialChars = ",=+<>#;"

// ParsedATV holds a single parsed attribute type name/OID and either a string
// value or a pre-decoded ASN.1 element (when written in RFC 2253 `#hex` form).
type ParsedATV struct {
	Type    string
	Value   string
	Element asn1.Element
}

// ParseDN parses an RFC 2253 / RFC 1779 / RFC 4514 distinguished name string
// into X.501 order (most-significant RDN first, reversed from RFC 2253 order).
//
// PHP equivalent: SpomkyLabs\Pki\X501\DN\DNParser::parseString().
func ParseDN(dn string) ([][]ParsedATV, error) {
	p := &dnParser{s: dn}
	rdns, err := p.parseName()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.s) {
		return nil, fmt.Errorf("%w: parser finished before end of string, remaining: %s", ErrInvalidDN, p.s[p.pos:])
	}
	return rdns, nil
}

// EscapeDNString escapes an attribute value string according to RFC 2253 §2.4.
//
// PHP equivalent: SpomkyLabs\Pki\X501\DN\DNParser::escapeString().
func EscapeDNString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i, r := range runes {
		switch r {
		case ',', '+', '"', '\\', '<', '>', ';':
			b.WriteByte('\\')
			b.WriteRune(r)
			continue
		case ' ':
			if i == 0 || i == len(runes)-1 {
				b.WriteString(`\ `)
				continue
			}
			b.WriteByte(' ')
			continue
		case '#':
			if i == 0 {
				b.WriteString(`\#`)
				continue
			}
			b.WriteByte('#')
			continue
		}
		if unicode.Is(unicode.C, r) {
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], r)
			for _, oct := range buf[:n] {
				fmt.Fprintf(&b, "\\%02X", oct)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

type dnParser struct {
	s   string
	pos int
}

func (p *dnParser) skipWS() {
	for p.pos < len(p.s) && p.s[p.pos] == ' ' {
		p.pos++
	}
}

func (p *dnParser) parseName() ([][]ParsedATV, error) {
	var rdns [][]ParsedATV
	for p.pos < len(p.s) {
		rdn, err := p.parseNameComponent()
		if err != nil {
			return nil, err
		}
		rdns = append(rdns, rdn)
		if p.pos >= len(p.s) {
			break
		}
		p.skipWS()
		if p.pos >= len(p.s) {
			break
		}
		if p.s[p.pos] != ',' && p.s[p.pos] != ';' {
			break
		}
		p.pos++
		p.skipWS()
	}
	// Reverse from RFC 2253 order to X.501 order.
	for i, j := 0, len(rdns)-1; i < j; i, j = i+1, j-1 {
		rdns[i], rdns[j] = rdns[j], rdns[i]
	}
	return rdns, nil
}

func (p *dnParser) parseNameComponent() ([]ParsedATV, error) {
	var pairs []ParsedATV
	for p.pos < len(p.s) {
		atv, err := p.parseATV()
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, atv)
		p.skipWS()
		if p.pos >= len(p.s) || p.s[p.pos] != '+' {
			break
		}
		p.pos++
		p.skipWS()
	}
	return pairs, nil
}

func (p *dnParser) parseATV() (ParsedATV, error) {
	typ, err := p.parseAttrType()
	if err != nil {
		return ParsedATV{}, err
	}
	p.skipWS()
	if p.pos >= len(p.s) || p.s[p.pos] != '=' {
		return ParsedATV{}, fmt.Errorf("%w: invalid type and value pair", ErrInvalidDN)
	}
	p.pos++
	p.skipWS()
	if p.pos < len(p.s) && p.s[p.pos] == '#' {
		p.pos++
		raw, err := p.parseHexValue()
		if err != nil {
			return ParsedATV{}, err
		}
		u, err := asn1.FromDERExact(raw)
		if err != nil {
			return ParsedATV{}, fmt.Errorf("%w: invalid DER encoding from hexstring: %v", ErrInvalidDN, err)
		}
		return ParsedATV{Type: typ, Element: u.Element()}, nil
	}
	val, err := p.parseStringValue()
	if err != nil {
		return ParsedATV{}, err
	}
	return ParsedATV{Type: typ, Value: val}, nil
}

func (p *dnParser) parseAttrType() (string, error) {
	rem := p.s[p.pos:]
	// Check optional "oid." / "OID." prefix followed by dotted digits.
	if len(rem) >= 4 && strings.EqualFold(rem[:4], "oid.") {
		start := p.pos + 4
		end := scanDottedOID(p.s, start)
		if end > start {
			oid := p.s[start:end]
			p.pos = end
			return oid, nil
		}
	}
	if end := scanDottedOID(p.s, p.pos); end > p.pos {
		oid := p.s[p.pos:end]
		p.pos = end
		return oid, nil
	}
	// Attribute short name: ALPHA *(ALPHA / DIGIT / "-")
	if p.pos < len(p.s) && isASCIIAlpha(p.s[p.pos]) {
		start := p.pos
		p.pos++
		for p.pos < len(p.s) && (isASCIIAlpha(p.s[p.pos]) || isASCIIDigit(p.s[p.pos]) || p.s[p.pos] == '-') {
			p.pos++
		}
		return p.s[start:p.pos], nil
	}
	return "", fmt.Errorf("%w: invalid attribute type", ErrInvalidDN)
}

func scanDottedOID(s string, pos int) int {
	i := pos
	if i >= len(s) || !isASCIIDigit(s[i]) {
		return pos
	}
	for i < len(s) && isASCIIDigit(s[i]) {
		i++
	}
	for i < len(s) && s[i] == '.' {
		j := i + 1
		if j >= len(s) || !isASCIIDigit(s[j]) {
			break
		}
		for j < len(s) && isASCIIDigit(s[j]) {
			j++
		}
		i = j
	}
	return i
}

func (p *dnParser) parseStringValue() (string, error) {
	if p.pos >= len(p.s) {
		return "", nil
	}
	if p.s[p.pos] == '"' {
		return p.parseQuotedString()
	}
	return p.parsePlainString()
}

func (p *dnParser) parsePlainString() (string, error) {
	var b strings.Builder
	trailingWS := 0
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == '\\' {
			p.pos++
			esc, err := p.parseEscape()
			if err != nil {
				return "", err
			}
			b.Write(esc)
			trailingWS = 0
			continue
		}
		if c == '"' {
			return "", fmt.Errorf("%w: unexpected quotation mark", ErrInvalidDN)
		}
		if strings.IndexByte(dnSpecialChars, c) >= 0 {
			break
		}
		if c == ' ' {
			trailingWS++
		} else {
			trailingWS = 0
		}
		b.WriteByte(c)
		p.pos++
	}
	out := b.String()
	if trailingWS > 0 {
		out = out[:len(out)-trailingWS]
	}
	return out, nil
}

func (p *dnParser) parseQuotedString() (string, error) {
	p.pos++ // skip opening '"'
	var b strings.Builder
	closed := false
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == '\\' {
			p.pos++
			esc, err := p.parseEscape()
			if err != nil {
				return "", err
			}
			b.Write(esc)
			continue
		}
		if c == '"' {
			p.pos++
			closed = true
			break
		}
		b.WriteByte(c)
		p.pos++
	}
	if !closed {
		return "", fmt.Errorf("%w: unterminated quoted string", ErrInvalidDN)
	}
	return b.String(), nil
}

func (p *dnParser) parseEscape() ([]byte, error) {
	if p.pos >= len(p.s) {
		return nil, fmt.Errorf("%w: unexpected end of escape sequence", ErrInvalidDN)
	}
	c := p.s[p.pos]
	if strings.IndexByte(dnSpecialChars, c) >= 0 || c == ' ' || c == '"' || c == '\\' {
		p.pos++
		return []byte{c}, nil
	}
	// Hex pair(s): \XX
	if p.pos+2 <= len(p.s) && isHexDigit(p.s[p.pos]) && isHexDigit(p.s[p.pos+1]) {
		raw, err := hex.DecodeString(p.s[p.pos : p.pos+2])
		if err != nil {
			return nil, fmt.Errorf("%w: invalid hex escape", ErrInvalidDN)
		}
		p.pos += 2
		return raw, nil
	}
	return nil, fmt.Errorf("%w: invalid escape sequence \\%c", ErrInvalidDN, c)
}

func (p *dnParser) parseHexValue() ([]byte, error) {
	start := p.pos
	for p.pos < len(p.s) && isHexDigit(p.s[p.pos]) {
		p.pos++
	}
	hexStr := p.s[start:p.pos]
	if len(hexStr) == 0 || len(hexStr)%2 != 0 {
		return nil, fmt.Errorf("%w: invalid hexstring", ErrInvalidDN)
	}
	return hex.DecodeString(hexStr)
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isHexDigit(c byte) bool {
	return isASCIIDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
