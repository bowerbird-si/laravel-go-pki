// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package x509

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/pem"
	"github.com/bowerbird-si/laravel-go-pki/x501"
)

// X.509 certificate version constants (RFC 5280 §4.1.2.1).
const (
	Version1 = 0
	Version2 = 1
	Version3 = 2
)

// Serial number size limits matching upstream TBSCertificate.
const (
	MinRandomSerialSize     = 9
	DefaultRandomSerialSize = 20
	MaxSerialNumberSize     = 64
)

// ForbiddenCSRExtensions lists extension OIDs that TBSCertificateFromCSR never
// copies from an untrusted CSR (matching upstream TBSCertificate::FORBIDDEN_CSR_EXTENSIONS).
var ForbiddenCSRExtensions = slices.Clone(issuerExtensions)

var issuerExtensions = []string{
	OIDExtBasicConstraints,
	OIDExtKeyUsage,
	OIDExtExtendedKeyUsage,
	OIDExtNameConstraints,
	OIDExtPolicyConstraints,
	OIDExtPolicyMappings,
	OIDExtInhibitAnyPolicy,
	OIDExtCertificatePolicies,
	OIDExtAuthorityKeyIdentifier, OIDExtSubjectKeyIdentifier, OIDExtCRLDistributionPoints, OIDExtAuthorityInfoAccess,
}

// Time encodes an RFC 5280 §4.1.2.5 Time CHOICE: UTCTime for years < 2050,
// GeneralizedTime for years >= 2050 (fractional seconds truncated per RFC 5280).
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Time.
type Time struct {
	t time.Time
}

// NewTime constructs an X.509 Time normalized to UTC whole seconds.
func NewTime(t time.Time) Time {
	return Time{t: t.UTC().Truncate(time.Second)}
}

// TimeFromASN1 decodes a Time from UTCTime or GeneralizedTime.
func TimeFromASN1(u asn1.Unspecified) (Time, error) {
	t, err := u.AsTime()
	if err != nil {
		return Time{}, fmt.Errorf("%w: invalid Time: %v", ErrInvalidCertificate, err)
	}
	return Time{t: t.UTC()}, nil
}

// Value returns the underlying UTC time.Time.
func (t Time) Value() time.Time { return t.t }

// ToASN1 encodes t as UTCTime (year < 2050) or GeneralizedTime (year >= 2050).
func (t Time) ToASN1() asn1.Element {
	utc := t.t.UTC().Truncate(time.Second)
	if utc.Year() >= 1950 && utc.Year() < 2050 {
		return asn1.NewUTCTime(utc)
	}
	return asn1.NewGeneralizedTime(utc)
}

// Validity represents an X.509 certificate validity interval `[NotBefore, NotAfter]`.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Validity.
type Validity struct {
	NotBefore Time
	NotAfter  Time
}

// NewValidity constructs a Validity period.
func NewValidity(notBefore, notAfter time.Time) Validity {
	return Validity{
		NotBefore: NewTime(notBefore),
		NotAfter:  NewTime(notAfter),
	}
}

// ValidityFromASN1 decodes a strict 2-element Validity SEQUENCE.
func ValidityFromASN1(seq *asn1.Sequence) (Validity, error) {
	if seq == nil || seq.Len() != 2 {
		return Validity{}, fmt.Errorf("%w: Validity must have 2 elements", ErrInvalidCertificate)
	}
	el0, _ := seq.At(0)
	nb, err := TimeFromASN1(el0)
	if err != nil {
		return Validity{}, err
	}
	el1, _ := seq.At(1)
	na, err := TimeFromASN1(el1)
	if err != nil {
		return Validity{}, err
	}
	return Validity{NotBefore: nb, NotAfter: na}, nil
}

// ToASN1 encodes v as a 2-element ASN.1 SEQUENCE.
func (v Validity) ToASN1() *asn1.Sequence {
	return asn1.NewSequence(v.NotBefore.ToASN1(), v.NotAfter.ToASN1())
}

// TBSCertificate represents an X.509 TBSCertificate structure (RFC 5280 §4.1.2).
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\TBSCertificate.
type TBSCertificate struct {
	version         int
	versionExplicit bool
	serialNumber    *big.Int
	signature       *cryptotypes.AlgorithmIdentifier
	signatureRawDER []byte
	issuer          *x501.Name
	validity        Validity
	subject         *x501.Name
	subjectPKInfo   *cryptotypes.PublicKeyInfo
	issuerUniqueID  *asn1.BitString
	subjectUniqueID *asn1.BitString
	extensions      *Extensions
}

// NewTBSCertificate constructs a TBSCertificate whose version defaults
// automatically from its fields (v1 if no extensions/uniqueIDs, v2 if uniqueIDs,
// v3 if extensions are present), matching PHP TBSCertificate::create().
//
// PHP equivalent: TBSCertificate::create().
func NewTBSCertificate(
	subject *x501.Name,
	subjectPKInfo *cryptotypes.PublicKeyInfo,
	issuer *x501.Name,
	validity Validity,
) *TBSCertificate {
	return &TBSCertificate{
		version:       Version1,
		subject:       subject,
		subjectPKInfo: subjectPKInfo,
		issuer:        issuer,
		validity:      validity,
		extensions:    NewExtensions(),
	}
}

// TBSCertificateFromCSR builds a TBSCertificate from a CertificationRequest.
//
// Callers MUST verify the CSR signature before calling this function.
// allowedExtensionOIDs explicitly names which requested extensions to copy;
// passing nil copies no extensions (secure default). Passing any OID from
// [ForbiddenCSRExtensions] returns [ErrForbiddenExtension]. Critical unknown
// extensions are never copied. A non-critical SubjectKeyIdentifier computed
// from the CSR public key is always added.
//
// PHP equivalent: TBSCertificate::fromCSR().
func TBSCertificateFromCSR(
	cr *CertificationRequest,
	issuer *x501.Name,
	validity Validity,
	allowedExtensionOIDs []string,
) (*TBSCertificate, error) {
	if cr == nil || cr.Info() == nil {
		return nil, fmt.Errorf("%w: nil certification request", ErrInvalidCSR)
	}
	for _, oid := range allowedExtensionOIDs {
		if slices.Contains(issuerExtensions, oid) {
			return nil, fmt.Errorf("%w: %s cannot be copied from a CSR", ErrForbiddenExtension, oid)
		}
	}
	info := cr.Info()
	tbs := NewTBSCertificate(info.Subject(), info.SubjectPublicKeyInfo(), issuer, validity)
	var copied []Extension
	reqExts, err := info.ExtensionRequest()
	if err != nil {
		return nil, err
	}
	if reqExts != nil && len(allowedExtensionOIDs) > 0 {
		for _, ext := range reqExts.All() {
			if slices.Contains(issuerExtensions, ext.OID()) {
				continue
			}
			if !slices.Contains(allowedExtensionOIDs, ext.OID()) {
				continue
			}
			if _, isUnknown := ext.(*UnknownExtension); isUnknown && ext.Critical() {
				continue
			}
			copied = append(copied, ext)
		}
	}
	copied = append(copied, NewSubjectKeyIdentifier(false, info.SubjectPublicKeyInfo().KeyIdentifier()))
	tbs.extensions = NewExtensions(copied...)
	return tbs, nil
}

// TBSCertificateFromASN1 decodes a TBSCertificate from an ASN.1 SEQUENCE.
func TBSCertificateFromASN1(seq *asn1.Sequence) (*TBSCertificate, error) {
	if seq == nil || seq.Len() < 6 {
		return nil, fmt.Errorf("%w: TBSCertificate has too few elements", ErrInvalidCertificate)
	}
	if err := seq.AssertUniqueTagged("TBSCertificate"); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCertificate, err)
	}
	idx := 0
	version := Version1
	if seq.Has(idx) {
		el0, _ := seq.At(idx)
		if el0.IsTagged() && el0.TypeClass() == asn1.ClassContextSpecific && el0.Tag() == 0 {
			t0, _ := el0.AsTagged(0)
			exp, err := t0.Explicit()
			if err != nil {
				return nil, fmt.Errorf("%w: invalid version: %v", ErrInvalidCertificate, err)
			}
			iv, err := exp.AsInteger()
			if err != nil {
				return nil, fmt.Errorf("%w: invalid version integer: %v", ErrInvalidCertificate, err)
			}
			v, err := iv.Int()
			if err != nil || (v != Version1 && v != Version2 && v != Version3) {
				return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidCertificate, v)
			}
			version = v
			idx++
		}
	}
	if seq.Len() < idx+6 {
		return nil, fmt.Errorf("%w: TBSCertificate missing mandatory fields", ErrInvalidCertificate)
	}
	// Serial number
	serEl, _ := seq.At(idx)
	serInt, err := serEl.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid serialNumber: %v", ErrInvalidCertificate, err)
	}
	if len(serInt.SignedOctets()) > MaxSerialNumberSize {
		return nil, fmt.Errorf("%w: serialNumber exceeds %d octets", ErrInvalidCertificate, MaxSerialNumberSize)
	}
	idx++
	// Signature algorithm
	sigEl, _ := seq.At(idx)
	sigSeq, err := sigEl.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid TBS signature algorithm: %v", ErrInvalidCertificate, err)
	}
	sigAlgo, err := cryptotypes.AlgorithmIdentifierFromASN1(sigSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCertificate, err)
	}
	sigAlgoDER, err := sigSeq.ToDER()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCertificate, err)
	}
	idx++
	// Issuer
	issEl, _ := seq.At(idx)
	issSeq, err := issEl.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid issuer: %v", ErrInvalidCertificate, err)
	}
	issuer, err := x501.NameFromASN1(issSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid issuer: %v", ErrInvalidCertificate, err)
	}
	idx++
	// Validity
	valEl, _ := seq.At(idx)
	valSeq, err := valEl.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid validity: %v", ErrInvalidCertificate, err)
	}
	validity, err := ValidityFromASN1(valSeq)
	if err != nil {
		return nil, err
	}
	idx++
	// Subject
	subEl, _ := seq.At(idx)
	subSeq, err := subEl.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subject: %v", ErrInvalidCertificate, err)
	}
	subject, err := x501.NameFromASN1(subSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subject: %v", ErrInvalidCertificate, err)
	}
	idx++
	// SubjectPublicKeyInfo
	spkiEl, _ := seq.At(idx)
	spkiSeq, err := spkiEl.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subjectPublicKeyInfo: %v", ErrInvalidCertificate, err)
	}
	spki, err := cryptotypes.PublicKeyInfoFromASN1(spkiSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCertificate, err)
	}
	idx++

	if err := seq.AssertTaggedFields("TBSCertificate", idx, 1, 2, 3); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCertificate, err)
	}
	tbs := &TBSCertificate{
		version:         version,
		versionExplicit: true,
		serialNumber:    serInt.BigInt(),
		signature:       sigAlgo,
		signatureRawDER: sigAlgoDER,
		issuer:          issuer,
		validity:        validity,
		subject:         subject,
		subjectPKInfo:   spki,
		extensions:      NewExtensions(),
	}
	if seq.HasTagged(1) {
		if version < Version2 {
			return nil, fmt.Errorf("%w: issuerUniqueID requires version 2 or 3", ErrInvalidCertificate)
		}
		t1, _ := seq.GetTagged(1)
		imp, err := t1.Implicit(asn1.TagBitString)
		if err != nil {
			return nil, fmt.Errorf("%w: issuerUniqueID: %v", ErrInvalidCertificate, err)
		}
		tbs.issuerUniqueID, err = imp.AsBitString()
		if err != nil {
			return nil, fmt.Errorf("%w: issuerUniqueID: %v", ErrInvalidCertificate, err)
		}
	}
	if seq.HasTagged(2) {
		if version < Version2 {
			return nil, fmt.Errorf("%w: subjectUniqueID requires version 2 or 3", ErrInvalidCertificate)
		}
		t2, _ := seq.GetTagged(2)
		imp, err := t2.Implicit(asn1.TagBitString)
		if err != nil {
			return nil, fmt.Errorf("%w: subjectUniqueID: %v", ErrInvalidCertificate, err)
		}
		tbs.subjectUniqueID, err = imp.AsBitString()
		if err != nil {
			return nil, fmt.Errorf("%w: subjectUniqueID: %v", ErrInvalidCertificate, err)
		}
	}
	if seq.HasTagged(3) {
		if version < Version3 {
			return nil, fmt.Errorf("%w: extensions require version 3", ErrInvalidCertificate)
		}
		t3, _ := seq.GetTagged(3)
		exp, err := t3.Explicit()
		if err != nil {
			return nil, fmt.Errorf("%w: extensions: %v", ErrInvalidCertificate, err)
		}
		extSeq, err := exp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: extensions: %v", ErrInvalidCertificate, err)
		}
		tbs.extensions, err = ExtensionsFromASN1(extSeq)
		if err != nil {
			return nil, err
		}
	}
	return tbs, nil
}

// Accessors and builders for TBSCertificate.
func (t *TBSCertificate) Version() int {
	if t.versionExplicit {
		return t.version
	}
	if t.extensions != nil && t.extensions.Len() > 0 {
		return Version3
	}
	if t.issuerUniqueID != nil || t.subjectUniqueID != nil {
		return Version2
	}
	return Version1
}
func (t *TBSCertificate) SerialNumber() *big.Int {
	if t.serialNumber == nil {
		return nil
	}
	return new(big.Int).Set(t.serialNumber)
}
func (t *TBSCertificate) SignatureAlgorithm() *cryptotypes.AlgorithmIdentifier { return t.signature }
func (t *TBSCertificate) Issuer() *x501.Name                                   { return t.issuer }
func (t *TBSCertificate) Validity() Validity                                   { return t.validity }
func (t *TBSCertificate) Subject() *x501.Name                                  { return t.subject }
func (t *TBSCertificate) SubjectPublicKeyInfo() *cryptotypes.PublicKeyInfo     { return t.subjectPKInfo }
func (t *TBSCertificate) IssuerUniqueID() *asn1.BitString                      { return t.issuerUniqueID }
func (t *TBSCertificate) SubjectUniqueID() *asn1.BitString                     { return t.subjectUniqueID }
func (t *TBSCertificate) Extensions() *Extensions {
	if t.extensions == nil {
		return NewExtensions()
	}
	return t.extensions
}

// WithVersion returns a copy with the specified X.509 version (Version1/2/3).
func (t *TBSCertificate) WithVersion(v int) *TBSCertificate {
	cp := *t
	cp.version = v
	cp.versionExplicit = true
	return &cp
}

// WithSerialNumber returns a copy with the given serial number.
func (t *TBSCertificate) WithSerialNumber(serial *big.Int) *TBSCertificate {
	cp := *t
	if serial != nil {
		cp.serialNumber = new(big.Int).Set(serial)
	}
	return &cp
}

// WithRandomSerialNumber returns a copy with a fresh CSPRNG positive serial of
// size bytes (at least 9 bytes recommended; defaults to 20 when size <= 0).
func (t *TBSCertificate) WithRandomSerialNumber(size int) (*TBSCertificate, error) {
	if size <= 0 {
		size = DefaultRandomSerialSize
	}
	ser, err := generateRandomSerial(size)
	if err != nil {
		return nil, err
	}
	return t.WithSerialNumber(ser), nil
}

// WithExtensions returns a copy with its extensions replaced by exts.
func (t *TBSCertificate) WithExtensions(exts ...Extension) *TBSCertificate {
	cp := *t
	cp.extensions = NewExtensions(exts...)
	return &cp
}

// WithAdditionalExtensions returns a copy with exts added or updated by OID.
func (t *TBSCertificate) WithAdditionalExtensions(exts ...Extension) *TBSCertificate {
	cp := *t
	cp.extensions = t.Extensions().WithExtensions(exts...)
	return &cp
}

// WithIssuerCertificate copies the issuer's subject as issuer and attaches an
// AuthorityKeyIdentifier extension derived from the issuer's SKI or public key.
func (t *TBSCertificate) WithIssuerCertificate(issuerCert *Certificate) *TBSCertificate {
	cp := *t
	cp.issuer = issuerCert.TBSCertificate().Subject()
	var keyID []byte
	if ski, ok := issuerCert.TBSCertificate().Extensions().SubjectKeyIdentifier(); ok {
		keyID = ski.KeyID()
	} else {
		keyID = issuerCert.TBSCertificate().SubjectPublicKeyInfo().KeyIdentifier()
	}
	cp.extensions = cp.Extensions().WithExtensions(NewAuthorityKeyIdentifier(false, keyID, nil, nil))
	return &cp
}

// ToASN1 encodes t as an ASN.1 SEQUENCE.
func (t *TBSCertificate) ToASN1() (*asn1.Sequence, error) {
	if t.serialNumber == nil || t.signature == nil || t.issuer == nil || t.subject == nil || t.subjectPKInfo == nil {
		return nil, fmt.Errorf("%w: TBSCertificate missing required fields", ErrInvalidCertificate)
	}
	var elems []asn1.Element
	if t.Version() != Version1 {
		elems = append(elems, asn1.NewExplicitlyTagged(0, asn1.NewInteger(int64(t.Version()))))
	}
	sigSeq, err := t.signature.ToASN1()
	if err != nil {
		return nil, err
	}
	issSeq, err := t.issuer.ToASN1()
	if err != nil {
		return nil, err
	}
	subSeq, err := t.subject.ToASN1()
	if err != nil {
		return nil, err
	}
	spkiSeq, err := t.subjectPKInfo.ToASN1()
	if err != nil {
		return nil, err
	}
	elems = append(elems,
		asn1.NewIntegerBig(t.serialNumber),
		sigSeq,
		issSeq,
		t.validity.ToASN1(),
		subSeq,
		spkiSeq,
	)
	if t.issuerUniqueID != nil {
		elems = append(elems, asn1.NewImplicitlyTagged(1, t.issuerUniqueID))
	}
	if t.subjectUniqueID != nil {
		elems = append(elems, asn1.NewImplicitlyTagged(2, t.subjectUniqueID))
	}
	if t.extensions != nil && t.extensions.Len() > 0 {
		extSeq, err := t.extensions.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewExplicitlyTagged(3, extSeq))
	}
	return asn1.NewSequence(elems...), nil
}

// Sign signs the TBSCertificate using algo, privKey, and crypto engine (defaults
// to [cryptotypes.DefaultCrypto] when engine is nil).
//
// PHP equivalent: TBSCertificate::sign().
func (t *TBSCertificate) Sign(
	algo *cryptotypes.AlgorithmIdentifier,
	privKey *cryptotypes.PrivateKeyInfo,
	engine cryptotypes.Crypto,
) (*Certificate, error) {
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	cp := *t
	cp.signature = algo
	if cp.serialNumber == nil {
		ser, err := generateRandomSerial(DefaultRandomSerialSize)
		if err != nil {
			return nil, err
		}
		cp.serialNumber = ser
	}
	tbsSeq, err := cp.ToASN1()
	if err != nil {
		return nil, err
	}
	tbsDER, err := tbsSeq.ToDER()
	if err != nil {
		return nil, err
	}
	sig, err := engine.Sign(tbsDER, privKey, algo)
	if err != nil {
		return nil, err
	}
	algoSeq, err := algo.ToASN1()
	if err != nil {
		return nil, err
	}
	tbsRaw, err := asn1.NewDERData(tbsDER)
	if err != nil {
		return nil, err
	}
	outerDER, err := asn1.NewSequence(tbsRaw, algoSeq, sig.BitString()).ToDER()
	if err != nil {
		return nil, err
	}
	return &Certificate{
		tbs:      &cp,
		sigAlgo:  algo,
		sig:      sig,
		tbsDER:   tbsDER,
		outerDER: outerDER,
	}, nil
}

func generateRandomSerial(size int) (*big.Int, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("x509: failed to generate random serial: %w", err)
	}
	// Ensure positive non-zero serial with clear sign bit.
	buf[0] &= 0x7F
	if buf[0] == 0 {
		buf[0] = 0x01
	}
	return new(big.Int).SetBytes(buf), nil
}

// Certificate represents a signed X.509 public key certificate (RFC 5280 §4.1).
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\Certificate.
type Certificate struct {
	tbs      *TBSCertificate
	sigAlgo  *cryptotypes.AlgorithmIdentifier
	sig      *cryptotypes.Signature
	tbsDER   []byte
	outerDER []byte
}

// CertificateFromDER decodes an X.509 certificate from DER bytes using [asn1.DefaultLimits].
//
// PHP equivalent: Certificate::fromDER().
func CertificateFromDER(der []byte) (*Certificate, error) {
	return CertificateFromDERWithLimits(der, asn1.DefaultLimits())
}

// CertificateFromDERWithLimits decodes an X.509 certificate within limits.
func CertificateFromDERWithLimits(der []byte, limits asn1.Limits) (*Certificate, error) {
	env, err := decodeSignedDEREnvelope(der, limits, ErrInvalidCertificate)
	if err != nil {
		return nil, err
	}
	tbs, err := TBSCertificateFromASN1(env.tbsSeq)
	if err != nil {
		return nil, err
	}
	// RFC 5280 §4.1.1.2: outer signatureAlgorithm must match inner TBSCertificate.signature byte for byte.
	if tbs.signature.OID() != env.sigAlgo.OID() || !bytes.Equal(tbs.signatureRawDER, env.sigAlgoDER) {
		return nil, fmt.Errorf("%w: signature algorithm mismatch between outer Certificate and TBSCertificate", ErrInvalidCertificate)
	}
	return &Certificate{
		tbs:      tbs,
		sigAlgo:  env.sigAlgo,
		sig:      env.sig,
		tbsDER:   env.tbsDER,
		outerDER: env.outerDER,
	}, nil
}

// CertificateFromPEM decodes an X.509 certificate from a CERTIFICATE PEM block.
//
// PHP equivalent: Certificate::fromPEM().
func CertificateFromPEM(p *pem.PEM) (*Certificate, error) {
	if p == nil || p.Type() != pem.TypeCertificate {
		return nil, fmt.Errorf("%w: expected CERTIFICATE PEM block", ErrInvalidCertificate)
	}
	return CertificateFromDER(p.Data())
}

func (c *Certificate) TBSCertificate() *TBSCertificate                      { return c.tbs }
func (c *Certificate) SignatureAlgorithm() *cryptotypes.AlgorithmIdentifier { return c.sigAlgo }
func (c *Certificate) SignatureValue() *cryptotypes.Signature               { return c.sig }

// ToDER returns the exact DER encoding of c.
func (c *Certificate) ToDER() ([]byte, error) {
	if len(c.outerDER) > 0 {
		return bytes.Clone(c.outerDER), nil
	}
	tbsSeq, err := c.tbs.ToASN1()
	if err != nil {
		return nil, err
	}
	algoSeq, err := c.sigAlgo.ToASN1()
	if err != nil {
		return nil, err
	}
	return asn1.NewSequence(tbsSeq, algoSeq, c.sig.BitString()).ToDER()
}

// ToPEM encodes c as a CERTIFICATE PEM block.
func (c *Certificate) ToPEM() (*pem.PEM, error) {
	der, err := c.ToDER()
	if err != nil {
		return nil, err
	}
	return pem.New(pem.TypeCertificate, der), nil
}

// IsSelfIssued reports whether subject DN equals issuer DN per RFC 5280 §6.1.
func (c *Certificate) IsSelfIssued() (bool, error) {
	return c.tbs.Subject().Equals(c.tbs.Issuer())
}

// Verify checks c's signature against pubKey over the exact wire TBS bytes.
// Never panics or leaks algorithm mismatch as an unexpected error; returns false
// on verification failure.
//
// PHP equivalent: Certificate::verify().
func (c *Certificate) Verify(pubKey *cryptotypes.PublicKeyInfo, engine cryptotypes.Crypto) (bool, error) {
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	tbsDER := c.tbsDER
	if len(tbsDER) == 0 {
		seq, err := c.tbs.ToASN1()
		if err != nil {
			return false, err
		}
		tbsDER, err = seq.ToDER()
		if err != nil {
			return false, err
		}
	}
	return engine.Verify(tbsDER, c.sig, pubKey, c.sigAlgo)
}

// Equals compares two certificates byte-for-byte in constant time.
//
// PHP equivalent: Certificate::equals().
func (c *Certificate) Equals(other *Certificate) bool {
	if c == nil || other == nil {
		return c == other
	}
	a, err1 := c.ToDER()
	b, err2 := other.ToDER()
	if err1 != nil || err2 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// HasEqualSubjectIdentity checks whether c and other share the same serial
// number, subject public key identifier, and subject DN (not full DER equality).
//
// PHP equivalent: Certificate::hasEqualSubjectIdentity().
func (c *Certificate) HasEqualSubjectIdentity(other *Certificate) (bool, error) {
	if c == nil || other == nil {
		return c == other, nil
	}
	if c.tbs.SerialNumber().Cmp(other.tbs.SerialNumber()) != 0 {
		return false, nil
	}
	if !bytes.Equal(c.tbs.SubjectPublicKeyInfo().KeyIdentifier(), other.tbs.SubjectPublicKeyInfo().KeyIdentifier()) {
		return false, nil
	}
	return c.tbs.Subject().Equals(other.tbs.Subject())
}

// CertificateBundle holds an unordered set of X.509 certificates indexed by SKI.
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\CertificateBundle.
type CertificateBundle struct {
	certs []*Certificate
}

// NewCertificateBundle builds a CertificateBundle.
func NewCertificateBundle(certs ...*Certificate) *CertificateBundle {
	out := make([]*Certificate, 0, len(certs))
	for _, c := range certs {
		if c != nil {
			out = append(out, c)
		}
	}
	return &CertificateBundle{certs: out}
}

// CertificateBundleFromPEMBundle decodes all CERTIFICATE blocks in bundle.
func CertificateBundleFromPEMBundle(bundle *pem.Bundle) (*CertificateBundle, error) {
	if bundle == nil {
		return NewCertificateBundle(), nil
	}
	var certs []*Certificate
	for _, p := range bundle.All() {
		if p.Type() != pem.TypeCertificate {
			continue
		}
		c, err := CertificateFromPEM(p)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return NewCertificateBundle(certs...), nil
}

func (b *CertificateBundle) All() []*Certificate {
	if b == nil {
		return nil
	}
	return slices.Clone(b.certs)
}

func (b *CertificateBundle) Len() int {
	if b == nil {
		return 0
	}
	return len(b.certs)
}

func (b *CertificateBundle) WithCertificates(certs ...*Certificate) *CertificateBundle {
	out := slices.Clone(b.All())
	for _, c := range certs {
		if c != nil {
			out = append(out, c)
		}
	}
	return &CertificateBundle{certs: out}
}

// Contains reports whether cert is in b using full byte-exact [Certificate.Equals].
func (b *CertificateBundle) Contains(cert *Certificate) bool {
	if b == nil || cert == nil {
		return false
	}
	for _, c := range b.certs {
		if c.Equals(cert) {
			return true
		}
	}
	return false
}

// AllBySubjectKeyID returns certificates in b whose SKI extension matches keyID.
func (b *CertificateBundle) AllBySubjectKeyID(keyID []byte) []*Certificate {
	if b == nil || len(keyID) == 0 {
		return nil
	}
	var computed, declared []*Certificate
	for _, c := range b.certs {
		t := c.TBSCertificate()
		if bytes.Equal(t.SubjectPublicKeyInfo().KeyIdentifier(), keyID) {
			computed = append(computed, c)
		} else if ski, ok := t.Extensions().SubjectKeyIdentifier(); ok && bytes.Equal(ski.KeyID(), keyID) {
			declared = append(declared, c)
		}
	}
	return append(computed, declared...)
}

// CertificateChain holds an ordered chain from end-entity (index 0) to root (last).
//
// PHP equivalent: SpomkyLabs\Pki\X509\Certificate\CertificateChain.
type CertificateChain struct {
	certs []*Certificate
}

// NewCertificateChain constructs a CertificateChain.
func NewCertificateChain(certs ...*Certificate) *CertificateChain {
	out := make([]*Certificate, 0, len(certs))
	for _, c := range certs {
		if c != nil {
			out = append(out, c)
		}
	}
	return &CertificateChain{certs: out}
}

// CertificateChainFromPEMBundle decodes a PEMBundle into a CertificateChain.
func CertificateChainFromPEMBundle(bundle *pem.Bundle) (*CertificateChain, error) {
	cb, err := CertificateBundleFromPEMBundle(bundle)
	if err != nil {
		return nil, err
	}
	return NewCertificateChain(cb.All()...), nil
}

func (c *CertificateChain) Certificates() []*Certificate {
	if c == nil {
		return nil
	}
	return slices.Clone(c.certs)
}

func (c *CertificateChain) Len() int {
	if c == nil {
		return 0
	}
	return len(c.certs)
}

// EndEntityCertificate returns the first certificate in the chain.
func (c *CertificateChain) EndEntityCertificate() (*Certificate, error) {
	if c == nil || len(c.certs) == 0 {
		return nil, fmt.Errorf("%w: empty certificate chain", ErrNotFound)
	}
	return c.certs[0], nil
}

// TrustAnchorCertificate returns the last certificate in the chain.
func (c *CertificateChain) TrustAnchorCertificate() (*Certificate, error) {
	if c == nil || len(c.certs) == 0 {
		return nil, fmt.Errorf("%w: empty certificate chain", ErrNotFound)
	}
	return c.certs[len(c.certs)-1], nil
}

// CertificationPath converts c into a peer-supplied [CertificationPath] in
// root-to-leaf order (which requires an explicit trust anchor during validation).
func (c *CertificateChain) CertificationPath() (*CertificationPath, error) {
	return CertificationPathFromCertificateChain(c)
}
