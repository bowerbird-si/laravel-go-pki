// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

// Package pem implements RFC 7468 textual encoding and decoding (PEM) for
// cryptographic structures.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoEncoding\PEM and PEMBundle.
package pem

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// Well-known RFC 7468 PEM labels.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoEncoding\PEM::TYPE_*.
const (
	TypeCertificate          = "CERTIFICATE"
	TypeCRL                  = "X509 CRL"
	TypeCertificateRequest   = "CERTIFICATE REQUEST"
	TypeAttributeCertificate = "ATTRIBUTE CERTIFICATE"
	TypePrivateKey           = "PRIVATE KEY"
	TypePublicKey            = "PUBLIC KEY"
	TypeEncryptedPrivateKey  = "ENCRYPTED PRIVATE KEY"
	TypeRSAPrivateKey        = "RSA PRIVATE KEY"
	TypeRSAPublicKey         = "RSA PUBLIC KEY"
	TypeECPrivateKey         = "EC PRIVATE KEY"
	TypePKCS7                = "PKCS7"
	TypeCMS                  = "CMS"
)

// Default decode limits for untrusted PEM input.
const (
	DefaultMaxInputBytes = 16 * 1024 * 1024 // 16 MiB
	DefaultMaxBlocks     = 4096
)

// Sentinel errors returned by PEM parsing and encoding helpers.
var (
	ErrInvalidPEM   = errors.New("pem: not a PEM formatted string")
	ErrDecodeBase64 = errors.New("pem: failed to decode PEM data")
	ErrNoPEMBlocks  = errors.New("pem: no PEM blocks")
	ErrEmptyBundle  = errors.New("pem: empty PEM bundle")
	ErrInputLimit   = errors.New("pem: input exceeds maximum allowed size")
	ErrBlockLimit   = errors.New("pem: number of PEM blocks exceeds limit")
)

// Limits bounds the size and block count of untrusted PEM input.
type Limits struct {
	MaxInputBytes int
	MaxBlocks     int
}

// DefaultLimits returns conservative defaults suitable for untrusted PEM input.
func DefaultLimits() Limits {
	return Limits{
		MaxInputBytes: DefaultMaxInputBytes,
		MaxBlocks:     DefaultMaxBlocks,
	}
}

func (l Limits) normalized() Limits {
	if l.MaxInputBytes <= 0 {
		l.MaxInputBytes = DefaultMaxInputBytes
	}
	if l.MaxBlocks <= 0 {
		l.MaxBlocks = DefaultMaxBlocks
	}
	return l
}

// PEM represents a single RFC 7468 encapsulated cryptographic structure.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoEncoding\PEM.
type PEM struct {
	headers [][2]string
	typ     string
	data    []byte
}

// New creates a new PEM block with the given label and payload bytes.
//
// PHP equivalent: PEM::create().
func New(typ string, data []byte) *PEM {
	return &PEM{
		typ:  typ,
		data: bytes.Clone(data),
	}
}

// Type returns the PEM encapsulation label (for example "CERTIFICATE").
//
// PHP equivalent: PEM::type().
func (p *PEM) Type() string {
	if p == nil {
		return ""
	}
	return p.typ
}

// Data returns a copy of the decoded binary payload.
//
// PHP equivalent: PEM::data().
func (p *PEM) Data() []byte {
	if p == nil {
		return nil
	}
	return bytes.Clone(p.data)
}

// Equal reports whether p and other have the same type and payload bytes.
func (p *PEM) Equal(other *PEM) bool {
	if p == nil || other == nil {
		return p == other
	}
	return p.typ == other.typ && bytes.Equal(p.data, other.data)
}

// String redacts private keys. Use Encode for explicit export.
func (p PEM) String() string {
	if strings.Contains(p.typ, "PRIVATE KEY") {
		return "[redacted private key]"
	}
	return p.Encode()
}

// GoString omits key bytes from Go syntax formatting.
func (p PEM) GoString() string { return p.String() }

// Encode encodes the PEM block with 64-character base64 line wrapping and no
// trailing newline after the footer, matching PHP's PEM::string().
//
// PHP equivalent: PEM::string() / PEM::__toString().
func (p *PEM) Encode() string {
	if p == nil {
		return ""
	}
	b64 := base64.StdEncoding.EncodeToString(p.data)
	var b strings.Builder
	b.Grow(len(p.typ)*2 + 34 + len(b64) + len(b64)/64 + 2)
	b.WriteString("-----BEGIN ")
	b.WriteString(p.typ)
	b.WriteString("-----\n")
	for _, h := range p.headers {
		b.WriteString(h[0] + ": " + h[1] + "\n")
	}
	if len(p.headers) > 0 {
		b.WriteByte('\n')
	}
	for i := 0; i < len(b64); i += 64 {
		end := min(i+64, len(b64))
		b.WriteString(b64[i:end])
		if end < len(b64) {
			b.WriteByte('\n')
		}
	}
	b.WriteString("\n-----END ")
	b.WriteString(p.typ)
	b.WriteString("-----")
	return b.String()
}

// FromString decodes the first PEM block found in str using [DefaultLimits].
//
// PHP equivalent: PEM::fromString().
func FromString(str string) (*PEM, error) {
	return FromStringWithLimits(str, DefaultLimits())
}

// FromStringWithLimits decodes the first PEM block found in str within limits.
func FromStringWithLimits(str string, limits Limits) (*PEM, error) {
	lim := limits.normalized()
	if len(str) > lim.MaxInputBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrInputLimit, len(str), lim.MaxInputBytes)
	}
	label, payload, _, ok := scanNextBlock(str, 0)
	if !ok {
		return nil, ErrInvalidPEM
	}
	headers, payload, err := splitHeaders(payload)
	if err != nil {
		return nil, err
	}
	data, err := decodePayload(payload)
	if err != nil {
		return nil, err
	}
	return &PEM{typ: label, data: data, headers: headers}, nil
}

// FromFile reads filename and decodes the first PEM block using [DefaultLimits].
//
// PHP equivalent: PEM::fromFile().
func FromFile(filename string) (*PEM, error) {
	return FromFileWithLimits(filename, DefaultLimits())
}

// FromFileWithLimits reads filename and decodes the first PEM block within limits.
func FromFileWithLimits(filename string, limits Limits) (*PEM, error) {
	raw, err := readFileBounded(filename, limits.normalized().MaxInputBytes)
	if err != nil {
		return nil, err
	}
	return FromStringWithLimits(string(raw), limits)
}

// Bundle holds an ordered sequence of PEM blocks.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoEncoding\PEMBundle.
type Bundle struct {
	pems []*PEM
}

// NewBundle creates a PEM bundle from the given PEM blocks.
//
// PHP equivalent: PEMBundle::create().
func NewBundle(pems ...*PEM) *Bundle {
	out := make([]*PEM, 0, len(pems))
	for _, p := range pems {
		if p != nil {
			out = append(out, New(p.typ, p.data))
		}
	}
	return &Bundle{pems: out}
}

// BundleFromString decodes all PEM blocks found in str using [DefaultLimits].
//
// PHP equivalent: PEMBundle::fromString().
func BundleFromString(str string) (*Bundle, error) {
	return BundleFromStringWithLimits(str, DefaultLimits())
}

// BundleFromStringWithLimits decodes all PEM blocks found in str within limits.
func BundleFromStringWithLimits(str string, limits Limits) (*Bundle, error) {
	lim := limits.normalized()
	if len(str) > lim.MaxInputBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrInputLimit, len(str), lim.MaxInputBytes)
	}
	var pems []*PEM
	pos := 0
	for {
		label, payload, next, ok := scanNextBlock(str, pos)
		if !ok {
			break
		}
		if len(pems) >= lim.MaxBlocks {
			return nil, fmt.Errorf("%w: %d", ErrBlockLimit, lim.MaxBlocks)
		}
		headers, payload, err := splitHeaders(payload)
		if err != nil {
			return nil, err
		}
		data, err := decodePayload(payload)
		if err != nil {
			return nil, err
		}
		pems = append(pems, &PEM{typ: label, data: data, headers: headers})
		pos = next
	}
	if len(pems) == 0 {
		return nil, ErrNoPEMBlocks
	}
	return &Bundle{pems: pems}, nil
}

// BundleFromFile reads filename and decodes all PEM blocks using [DefaultLimits].
//
// PHP equivalent: PEMBundle::fromFile().
func BundleFromFile(filename string) (*Bundle, error) {
	return BundleFromFileWithLimits(filename, DefaultLimits())
}

// BundleFromFileWithLimits reads filename and decodes all PEM blocks within limits.
func BundleFromFileWithLimits(filename string, limits Limits) (*Bundle, error) {
	raw, err := readFileBounded(filename, limits.normalized().MaxInputBytes)
	if err != nil {
		return nil, err
	}
	return BundleFromStringWithLimits(string(raw), limits)
}

// WithPEMs returns a copy of the bundle with additional PEM blocks appended.
//
// PHP equivalent: PEMBundle::withPEMs().
func (b *Bundle) WithPEMs(pems ...*PEM) *Bundle {
	base := []*PEM(nil)
	if b != nil {
		base = slices.Clone(b.pems)
	}
	for _, p := range pems {
		if p != nil {
			base = append(base, New(p.typ, p.data))
		}
	}
	return &Bundle{pems: base}
}

// All returns a shallow copy of the slice of PEM blocks in the bundle.
//
// PHP equivalent: PEMBundle::all().
func (b *Bundle) All() []*PEM {
	if b == nil {
		return nil
	}
	return slices.Clone(b.pems)
}

// First returns the first PEM block in the bundle.
//
// PHP equivalent: PEMBundle::first().
func (b *Bundle) First() (*PEM, error) {
	if b == nil || len(b.pems) == 0 {
		return nil, ErrEmptyBundle
	}
	return b.pems[0], nil
}

// Last returns the last PEM block in the bundle.
//
// PHP equivalent: PEMBundle::last().
func (b *Bundle) Last() (*PEM, error) {
	if b == nil || len(b.pems) == 0 {
		return nil, ErrEmptyBundle
	}
	return b.pems[len(b.pems)-1], nil
}

// Len returns the number of PEM blocks in the bundle.
//
// PHP equivalent: PEMBundle::count().
func (b *Bundle) Len() int {
	if b == nil {
		return 0
	}
	return len(b.pems)
}

// String encodes all PEM blocks joined by a single newline.
//
// PHP equivalent: PEMBundle::string() / PEMBundle::__toString().
func (b Bundle) GoString() string { return b.String() }

// String formats the bundle with private key data omitted.
func (b Bundle) String() string { return b.render(false) }

// Encode explicitly exports every block including private keys.
func (b *Bundle) Encode() string { return b.render(true) }
func (b *Bundle) render(export bool) string {
	if b == nil || len(b.pems) == 0 {
		return ""
	}
	parts := make([]string, len(b.pems))
	for i, p := range b.pems {
		if export {
			parts[i] = p.Encode()
		} else {
			parts[i] = p.String()
		}
	}
	return strings.Join(parts, "\n")
}

func readFileBounded(filename string, maxBytes int) ([]byte, error) {
	info, err := os.Stat(filename)
	if err != nil {
		return nil, fmt.Errorf("pem: failed to read %s: %w", filename, err)
	}
	if info.Size() > int64(maxBytes) {
		return nil, fmt.Errorf("%w: %d > %d", ErrInputLimit, info.Size(), maxBytes)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("pem: failed to read %s: %w", filename, err)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrInputLimit, len(data), maxBytes)
	}
	return data, nil
}

const (
	beginPrefix = "-----BEGIN "
	endPrefix   = "-----END "
	dashes      = "-----"
)

// scanNextBlock performs a linear-time scan matching upstream PEM::PEM_REGEX:
//
//	(?:^|[\r\n])-----BEGIN ([A-Za-z0-9][A-Za-z0-9 ]*)-----(?=[\r\n])([A-Za-z0-9+/=\r\n\t ]{3,}+)(?<=[\r\n])-----END \1-----
//
// Because the payload character class excludes '-', every candidate BEGIN
// header scans forward once to the next non-payload character, avoiding
// backtracking altogether.
func scanNextBlock(s string, from int) (label, payload string, next int, ok bool) {
	n := len(s)
	i := from
	for i < n {
		idx := strings.Index(s[i:], beginPrefix)
		if idx < 0 {
			return "", "", n, false
		}
		start := i + idx
		// Must be at start of string or immediately preceded by CR or LF.
		if start > 0 && s[start-1] != '\n' && s[start-1] != '\r' {
			i = start + 1
			continue
		}
		labelStart := start + len(beginPrefix)
		if labelStart >= n || !isLabelFirst(s[labelStart]) {
			i = labelStart
			continue
		}
		j := labelStart + 1
		for j < n && isLabelChar(s[j]) {
			j++
		}
		if j+len(dashes) > n || s[j:j+len(dashes)] != dashes {
			i = j
			continue
		}
		candLabel := s[labelStart:j]
		payloadStart := j + len(dashes)
		// Lookahead: payload must begin with CR or LF.
		if payloadStart >= n || (s[payloadStart] != '\r' && s[payloadStart] != '\n') {
			i = payloadStart
			continue
		}
		// Consume maximal run of allowed payload bytes.
		k := payloadStart
		if _, rest, err := splitHeaders(s[k:]); err == nil {
			k = n - len(rest)
		}
		for k < n && isPayloadChar(s[k]) {
			k++
		}
		// Payload must be at least 3 bytes and end with CR or LF.
		if k-payloadStart < 3 || (s[k-1] != '\r' && s[k-1] != '\n') {
			i = k
			continue
		}
		// Must be immediately followed by -----END <candLabel>-----.
		endMarkerLen := len(endPrefix) + len(candLabel) + len(dashes)
		if k+endMarkerLen <= n &&
			s[k:k+len(endPrefix)] == endPrefix &&
			s[k+len(endPrefix):k+len(endPrefix)+len(candLabel)] == candLabel &&
			s[k+len(endPrefix)+len(candLabel):k+endMarkerLen] == dashes {
			return candLabel, s[payloadStart:k], k + endMarkerLen, true
		}
		// Advance past the consumed payload so scanning remains O(n).
		i = k
	}
	return "", "", n, false
}

func isLabelFirst(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isLabelChar(c byte) bool {
	return isLabelFirst(c) || c == ' '
}

func isPayloadChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '=' ||
		c == '\r' || c == '\n' || c == '\t' || c == ' '
}

func decodePayload(payload string) ([]byte, error) {
	var cleaned strings.Builder
	cleaned.Grow(len(payload))
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		if c == '\r' || c == '\n' || c == '\t' || c == ' ' {
			continue
		}
		cleaned.WriteByte(c)
	}
	s := cleaned.String()
	// RFC 7468 section 3 requires padded RFC 4648 base64 (length multiple of 4).
	if len(s)%4 != 0 {
		return nil, ErrDecodeBase64
	}
	// Reject '=' before the final two positions, and verify canonical padding.
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecodeBase64, err)
	}
	return decoded, nil
}

// Headers returns a copy of the RFC 1421 encapsulation fields (PEM::headers).
func (p *PEM) Headers() map[string]string {
	out := make(map[string]string)
	for _, h := range p.headers {
		out[h[0]] = h[1]
	}
	return out
}

// Header looks up a case-sensitive PEM field.
func (p *PEM) Header(name string) (string, bool) {
	for _, h := range p.headers {
		if h[0] == name {
			return h[1], true
		}
	}
	return "", false
}

// IsEncrypted reports traditional OpenSSL PEM encryption. PKCS#8 has its own label.
func (p *PEM) IsEncrypted() bool {
	if p == nil {
		return false
	}
	v, _ := p.Header("Proc-Type")
	a, b, ok := strings.Cut(v, ",")
	return ok && strings.TrimSpace(a) == "4" && strings.TrimSpace(b) == "ENCRYPTED"
}

func splitHeaders(payload string) ([][2]string, string, error) {
	rest := strings.TrimLeft(payload, "\r\n")
	var fields [][2]string
	seen := map[string]bool{}
	for {
		i := strings.IndexAny(rest, "\r\n")
		if i == 0 && len(fields) > 0 {
			return fields, rest, nil
		}
		if i < 1 {
			break
		}
		name, value, ok := strings.Cut(rest[:i], ":")
		if !ok {
			break
		}
		if name == "" || !isLabelFirst(name[0]) || seen[name] {
			return nil, "", ErrInvalidPEM
		}
		for j := range len(name) {
			if !isLabelFirst(name[j]) && name[j] != '-' {
				return nil, "", ErrInvalidPEM
			}
		}
		for j := range len(value) {
			if value[j] != 9 && (value[j] < 32 || value[j] > 126) {
				return nil, "", ErrInvalidPEM
			}
		}
		seen[name] = true
		fields = append(fields, [2]string{name, strings.Trim(value, " \t")})
		if strings.HasPrefix(rest[i:], "\r\n") {
			i++
		}
		rest = rest[i+1:]
	}
	if len(fields) != 0 {
		return nil, "", ErrInvalidPEM
	}
	return nil, payload, nil
}
