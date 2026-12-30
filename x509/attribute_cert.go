// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package x509

import (
	"bytes"
	"crypto"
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

// RFC 5755 Attribute Certificate constants and attribute OIDs.
const (
	ACVersion2 = 1

	OIDACAuthenticationInfo = "1.3.6.1.5.5.7.10.1"
	OIDACAccessIdentity     = "1.3.6.1.5.5.7.10.2"
	OIDACChargingIdentity   = "1.3.6.1.5.5.7.10.3"
	OIDACGroup              = "1.3.6.1.5.5.7.10.4"
	OIDACRole               = x501.OIDRole
)

// IssuerSerial identifies a public key certificate by issuer DN and serial number.
//
// PHP equivalent: SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial.
type IssuerSerial struct {
	Issuer    *GeneralNames
	Serial    *big.Int
	IssuerUID *asn1.BitString
}

// IssuerSerialFromCertificate creates an IssuerSerial pointing at cert.
func IssuerSerialFromCertificate(cert *Certificate) (*IssuerSerial, error) {
	gn, err := NewDirectoryName(cert.TBSCertificate().Issuer())
	if err != nil {
		return nil, err
	}
	return &IssuerSerial{
		Issuer:    NewGeneralNames(gn),
		Serial:    cert.TBSCertificate().SerialNumber(),
		IssuerUID: cert.TBSCertificate().IssuerUniqueID(),
	}, nil
}

// ToASN1 encodes s as an ASN.1 SEQUENCE.
func (s *IssuerSerial) ToASN1() (*asn1.Sequence, error) {
	gSeq, err := s.Issuer.ToASN1()
	if err != nil {
		return nil, err
	}
	elems := []asn1.Element{gSeq, asn1.NewIntegerBig(s.Serial)}
	if s.IssuerUID != nil {
		elems = append(elems, s.IssuerUID)
	}
	return asn1.NewSequence(elems...), nil
}

func issuerSerialFromASN1(seq *asn1.Sequence) (*IssuerSerial, error) {
	if seq == nil || (seq.Len() != 2 && seq.Len() != 3) {
		return nil, fmt.Errorf("%w: IssuerSerial must have 2 or 3 elements", ErrInvalidAttributeCert)
	}
	el0, _ := seq.At(0)
	gSeq, err := el0.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: IssuerSerial issuer: %v", ErrInvalidAttributeCert, err)
	}
	gn, err := GeneralNamesFromASN1(gSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	el1, _ := seq.At(1)
	serInt, err := el1.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: IssuerSerial serial: %v", ErrInvalidAttributeCert, err)
	}
	is := &IssuerSerial{Issuer: gn, Serial: serInt.BigInt()}
	if seq.Len() == 3 {
		el2, _ := seq.At(2)
		is.IssuerUID, err = el2.AsBitString()
		if err != nil {
			return nil, fmt.Errorf("%w: IssuerSerial issuerUID: %v", ErrInvalidAttributeCert, err)
		}
	}
	return is, nil
}

// ObjectDigestInfo represents RFC 5755 §4.2.2 ObjectDigestInfo.
type ObjectDigestInfo struct {
	DigestedObjectType int // 0=publicKey, 1=publicKeyCert, 2=otherObjectTypes
	OtherObjectTypeID  string
	DigestAlgorithm    *cryptotypes.AlgorithmIdentifier
	ObjectDigest       *asn1.BitString
}

func (o *ObjectDigestInfo) ToASN1() (*asn1.Sequence, error) {
	algoSeq, err := o.DigestAlgorithm.ToASN1()
	if err != nil {
		return nil, err
	}
	elems := []asn1.Element{asn1.NewEnumerated(int64(o.DigestedObjectType))}
	if o.OtherObjectTypeID != "" {
		oidEl, err := asn1.NewObjectIdentifier(o.OtherObjectTypeID)
		if err != nil {
			return nil, err
		}
		elems = append(elems, oidEl)
	}
	elems = append(elems, algoSeq, o.ObjectDigest)
	return asn1.NewSequence(elems...), nil
}

func objectDigestInfoFromASN1(seq *asn1.Sequence) (*ObjectDigestInfo, error) {
	if seq == nil || seq.Len() < 3 || seq.Len() > 4 {
		return nil, fmt.Errorf("%w: ObjectDigestInfo must have 3 or 4 elements", ErrInvalidAttributeCert)
	}
	el0, _ := seq.At(0)
	enumInt, err := el0.AsEnumerated()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	typ, err := enumInt.Int()
	if err != nil || typ < 0 || typ > 2 {
		return nil, fmt.Errorf("%w: invalid digestedObjectType %d", ErrInvalidAttributeCert, typ)
	}
	idx := 1
	otherOID := ""
	if seq.Has(idx, asn1.TagObjectIdentifier) {
		el, _ := seq.At(idx)
		o, _ := el.AsObjectIdentifier()
		otherOID = o.OID()
		idx++
	}
	if seq.Len() != idx+2 {
		return nil, fmt.Errorf("%w: malformed ObjectDigestInfo", ErrInvalidAttributeCert)
	}
	elAlgo, _ := seq.At(idx)
	algoSeq, err := elAlgo.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	algo, err := cryptotypes.AlgorithmIdentifierFromASN1(algoSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	elDig, _ := seq.At(idx + 1)
	dig, err := elDig.AsBitString()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	return &ObjectDigestInfo{
		DigestedObjectType: typ,
		OtherObjectTypeID:  otherOID,
		DigestAlgorithm:    algo,
		ObjectDigest:       dig,
	}, nil
}

// Holder identifies the holder of an AttributeCertificate (RFC 5755 §4.2.2).
//
// PHP equivalent: SpomkyLabs\Pki\X509\AttributeCertificate\Holder.
type Holder struct {
	BaseCertificateID *IssuerSerial
	EntityName        *GeneralNames
	ObjectDigestInfo  *ObjectDigestInfo
}

// ToASN1 encodes h as a SEQUENCE with implicit [0], [1], [2] fields.
func (h *Holder) ToASN1() (*asn1.Sequence, error) {
	var elems []asn1.Element
	if h.BaseCertificateID != nil {
		seq, err := h.BaseCertificateID.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(0, seq))
	}
	if h.EntityName != nil {
		seq, err := h.EntityName.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(1, seq))
	}
	if h.ObjectDigestInfo != nil {
		seq, err := h.ObjectDigestInfo.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(2, seq))
	}
	return asn1.NewSequence(elems...), nil
}

func holderFromASN1(seq *asn1.Sequence) (*Holder, error) {
	if seq == nil {
		return nil, fmt.Errorf("%w: nil Holder", ErrInvalidAttributeCert)
	}
	if err := seq.AssertTaggedFields("Holder", 0, 0, 1, 2); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	h := &Holder{}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp, err := t0.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: Holder [0]: %v", ErrInvalidAttributeCert, err)
		}
		s, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
		h.BaseCertificateID, err = issuerSerialFromASN1(s)
		if err != nil {
			return nil, err
		}
	}
	if seq.HasTagged(1) {
		t1, _ := seq.GetTagged(1)
		imp, err := t1.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: Holder [1]: %v", ErrInvalidAttributeCert, err)
		}
		s, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
		h.EntityName, err = GeneralNamesFromASN1(s)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
	}
	if seq.HasTagged(2) {
		t2, _ := seq.GetTagged(2)
		imp, err := t2.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: Holder [2]: %v", ErrInvalidAttributeCert, err)
		}
		s, err := imp.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
		h.ObjectDigestInfo, err = objectDigestInfoFromASN1(s)
		if err != nil {
			return nil, err
		}
	}
	return h, nil
}

// Identifies reports whether h identifies cert (by baseCertificateID or entityName).
func (h *Holder) Identifies(cert *Certificate) (bool, error) {
	if h == nil || cert == nil {
		return false, nil
	}
	t := cert.TBSCertificate()
	if id := h.BaseCertificateID; id != nil {
		if id.Serial == nil || id.Issuer == nil || id.Serial.Cmp(t.SerialNumber()) != 0 {
			return false, nil
		}
		dn, err := id.Issuer.FirstOf(TagDirectoryName)
		if err != nil {
			return false, nil
		}
		if ok, err := dn.DirectoryName().Equals(t.Issuer()); err != nil || !ok {
			return false, err
		}
		if uid := id.IssuerUID; uid != nil {
			got := t.IssuerUniqueID()
			if got == nil || got.UnusedBits() != uid.UnusedBits() || !bytes.Equal(got.Bytes(), uid.Bytes()) {
				return false, nil
			}
		}
	}
	if h.EntityName == nil {
		return h.BaseCertificateID != nil, nil
	}
	dn, err := h.EntityName.FirstOf(TagDirectoryName)
	if err != nil {
		return false, nil
	}
	if ok, err := dn.DirectoryName().Equals(t.Subject()); err != nil || ok {
		return ok, err
	}
	if san, ok := t.Extensions().SubjectAlternativeName(); ok {
		for _, alt := range san.Names().AllOf(TagDirectoryName) {
			if ok, err := dn.DirectoryName().Equals(alt.DirectoryName()); err != nil || ok {
				return ok, err
			}
		}
	}
	return false, nil
}

// V2Form represents RFC 5755 §4.2.3 AttCertIssuer v2Form `[0] IMPLICIT V2Form`.
//
// PHP equivalent: SpomkyLabs\Pki\X509\AttributeCertificate\V2Form.
type V2Form struct {
	IssuerName        *GeneralNames
	BaseCertificateID *IssuerSerial
	ObjectDigestInfo  *ObjectDigestInfo
}

// V2FormFromDN creates a V2Form naming the issuer by X.501 Distinguished Name.
func V2FormFromDN(dn *x501.Name) (*V2Form, error) {
	gn, err := NewDirectoryName(dn)
	if err != nil {
		return nil, err
	}
	return &V2Form{IssuerName: NewGeneralNames(gn)}, nil
}

func (v *V2Form) ToASN1() (asn1.Element, error) {
	var elems []asn1.Element
	if v.IssuerName != nil {
		seq, err := v.IssuerName.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, seq)
	}
	if v.BaseCertificateID != nil {
		seq, err := v.BaseCertificateID.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(0, seq))
	}
	if v.ObjectDigestInfo != nil {
		seq, err := v.ObjectDigestInfo.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, asn1.NewImplicitlyTagged(1, seq))
	}
	return asn1.NewImplicitlyTagged(0, asn1.NewSequence(elems...)), nil
}

func v2FormFromASN1(te asn1.TaggedElement) (*V2Form, error) {
	if te == nil || te.Tag() != 0 {
		return nil, fmt.Errorf("%w: AttCertIssuer must be v2Form [0]", ErrInvalidAttributeCert)
	}
	imp, err := te.Implicit(asn1.TagSequence)
	if err != nil {
		return nil, fmt.Errorf("%w: V2Form: %v", ErrInvalidAttributeCert, err)
	}
	seq, err := imp.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: V2Form: %v", ErrInvalidAttributeCert, err)
	}
	v := &V2Form{}
	idx := 0
	if seq.Has(idx, asn1.TagSequence) {
		el, _ := seq.At(idx)
		gSeq, _ := el.AsSequence()
		v.IssuerName, err = GeneralNamesFromASN1(gSeq)
		if err != nil {
			return nil, fmt.Errorf("%w: V2Form issuerName: %v", ErrInvalidAttributeCert, err)
		}
		idx++
	}
	if err := seq.AssertTaggedFields("V2Form", idx, 0, 1); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp0, err := t0.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
		s, err := imp0.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
		v.BaseCertificateID, err = issuerSerialFromASN1(s)
		if err != nil {
			return nil, err
		}
	}
	if seq.HasTagged(1) {
		t1, _ := seq.GetTagged(1)
		imp1, err := t1.Implicit(asn1.TagSequence)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
		s, err := imp1.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
		v.ObjectDigestInfo, err = objectDigestInfoFromASN1(s)
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}

// Identifies reports whether v identifies cert as the Attribute Authority.
func (v *V2Form) Identifies(cert *Certificate) (bool, error) {
	if v == nil || cert == nil || v.IssuerName == nil {
		return false, nil
	}
	for _, gn := range v.IssuerName.AllOf(TagDirectoryName) {
		eq, err := gn.DirectoryName().Equals(cert.TBSCertificate().Subject())
		if err != nil {
			return false, err
		}
		if eq {
			return true, nil
		}
	}
	return false, nil
}

// AttCertValidityPeriod holds the two GeneralizedTime bounds of an AC.
type AttCertValidityPeriod struct {
	NotBefore time.Time
	NotAfter  time.Time
}

func (p AttCertValidityPeriod) ToASN1() *asn1.Sequence {
	return asn1.NewSequence(
		asn1.NewGeneralizedTime(p.NotBefore.UTC()),
		asn1.NewGeneralizedTime(p.NotAfter.UTC()),
	)
}

func acValidityFromASN1(seq *asn1.Sequence) (AttCertValidityPeriod, error) {
	if seq == nil || seq.Len() != 2 {
		return AttCertValidityPeriod{}, fmt.Errorf("%w: AttCertValidityPeriod must have 2 elements", ErrInvalidAttributeCert)
	}
	el0, _ := seq.At(0)
	nb, err := el0.AsGeneralizedTime()
	if err != nil {
		return AttCertValidityPeriod{}, fmt.Errorf("%w: notBeforeTime: %v", ErrInvalidAttributeCert, err)
	}
	el1, _ := seq.At(1)
	na, err := el1.AsGeneralizedTime()
	if err != nil {
		return AttCertValidityPeriod{}, fmt.Errorf("%w: notAfterTime: %v", ErrInvalidAttributeCert, err)
	}
	return AttCertValidityPeriod{NotBefore: nb.Time(), NotAfter: na.Time()}, nil
}

// AttributeCertificateInfo represents RFC 5755 §4.1 AttributeCertificateInfo.
//
// PHP equivalent: SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo.
type AttributeCertificateInfo struct {
	version         int
	holder          *Holder
	issuer          *V2Form
	signature       *cryptotypes.AlgorithmIdentifier
	signatureRawDER []byte
	serialNumber    *big.Int
	validity        AttCertValidityPeriod
	attributes      []*x501.Attribute
	issuerUniqueID  *asn1.BitString
	extensions      *Extensions
}

// NewAttributeCertificateInfo creates an RFC 5755 v2 AttributeCertificateInfo.
func NewAttributeCertificateInfo(
	holder *Holder,
	issuer *V2Form,
	validity AttCertValidityPeriod,
	attrs ...*x501.Attribute,
) *AttributeCertificateInfo {
	return &AttributeCertificateInfo{
		version:    ACVersion2,
		holder:     holder,
		issuer:     issuer,
		validity:   validity,
		attributes: slices.Clone(attrs),
		extensions: NewExtensions(),
	}
}

func AttributeCertificateInfoFromASN1(seq *asn1.Sequence) (*AttributeCertificateInfo, error) {
	if seq == nil || seq.Len() < 7 || seq.Len() > 9 {
		return nil, fmt.Errorf("%w: AttributeCertificateInfo must have 7..9 elements", ErrInvalidAttributeCert)
	}
	el0, _ := seq.At(0)
	verInt, err := el0.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: version: %v", ErrInvalidAttributeCert, err)
	}
	ver, err := verInt.Int()
	if err != nil || ver != ACVersion2 {
		return nil, fmt.Errorf("%w: unsupported AC version %d", ErrInvalidAttributeCert, ver)
	}
	el1, _ := seq.At(1)
	hSeq, err := el1.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: holder: %v", ErrInvalidAttributeCert, err)
	}
	holder, err := holderFromASN1(hSeq)
	if err != nil {
		return nil, err
	}
	el2, _ := seq.At(2)
	issTag, err := el2.AsTagged(0)
	if err != nil {
		return nil, fmt.Errorf("%w: issuer: %v", ErrInvalidAttributeCert, err)
	}
	issuer, err := v2FormFromASN1(issTag)
	if err != nil {
		return nil, err
	}
	el3, _ := seq.At(3)
	sigSeq, err := el3.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrInvalidAttributeCert, err)
	}
	sigAlgo, err := cryptotypes.AlgorithmIdentifierFromASN1(sigSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	sigRawDER, err := sigSeq.ToDER()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
	}
	el4, _ := seq.At(4)
	serInt, err := el4.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: serialNumber: %v", ErrInvalidAttributeCert, err)
	}
	el5, _ := seq.At(5)
	valSeq, err := el5.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: attrCertValidityPeriod: %v", ErrInvalidAttributeCert, err)
	}
	validity, err := acValidityFromASN1(valSeq)
	if err != nil {
		return nil, err
	}
	el6, _ := seq.At(6)
	attrSeq, err := el6.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: attributes: %v", ErrInvalidAttributeCert, err)
	}
	attrs := make([]*x501.Attribute, 0, attrSeq.Len())
	for _, aEl := range attrSeq.Elements() {
		aSeq, err := aEl.AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: attribute: %v", ErrInvalidAttributeCert, err)
		}
		a, err := x501.AttributeFromASN1(aSeq)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAttributeCert, err)
		}
		attrs = append(attrs, a)
	}
	info := &AttributeCertificateInfo{
		version:         ver,
		holder:          holder,
		issuer:          issuer,
		signature:       sigAlgo,
		signatureRawDER: sigRawDER,
		serialNumber:    serInt.BigInt(),
		validity:        validity,
		attributes:      attrs,
		extensions:      NewExtensions(),
	}
	idx := 7
	if seq.Has(idx, asn1.TagBitString) {
		el, _ := seq.At(idx)
		info.issuerUniqueID, err = el.AsBitString()
		if err != nil {
			return nil, ErrInvalidAttributeCert
		}
		idx++
	}
	if seq.Has(idx, asn1.TagSequence) {
		el, _ := seq.At(idx)
		eSeq, _ := el.AsSequence()
		info.extensions, err = ExtensionsFromASN1(eSeq)
		if err != nil {
			return nil, err
		}
		idx++
	}
	if idx != seq.Len() {
		return nil, fmt.Errorf("%w: unexpected trailing elements in AttributeCertificateInfo", ErrInvalidAttributeCert)
	}
	return info, nil
}

func (i *AttributeCertificateInfo) Version() int    { return i.version }
func (i *AttributeCertificateInfo) Holder() *Holder { return i.holder }
func (i *AttributeCertificateInfo) Issuer() *V2Form { return i.issuer }
func (i *AttributeCertificateInfo) SignatureAlgorithm() *cryptotypes.AlgorithmIdentifier {
	return i.signature
}
func (i *AttributeCertificateInfo) SerialNumber() *big.Int {
	if i.serialNumber == nil {
		return nil
	}
	return new(big.Int).Set(i.serialNumber)
}
func (i *AttributeCertificateInfo) Validity() AttCertValidityPeriod { return i.validity }
func (i *AttributeCertificateInfo) Attributes() []*x501.Attribute   { return slices.Clone(i.attributes) }
func (i *AttributeCertificateInfo) Extensions() *Extensions {
	if i.extensions == nil {
		return NewExtensions()
	}
	return i.extensions
}

func (i *AttributeCertificateInfo) WithSerialNumber(ser *big.Int) *AttributeCertificateInfo {
	cp := *i
	cp.serialNumber = new(big.Int).Set(ser)
	return &cp
}

func (i *AttributeCertificateInfo) WithExtensions(exts ...Extension) *AttributeCertificateInfo {
	cp := *i
	cp.extensions = NewExtensions(exts...)
	return &cp
}

func (i *AttributeCertificateInfo) ToASN1() (*asn1.Sequence, error) {
	hSeq, err := i.holder.ToASN1()
	if err != nil {
		return nil, err
	}
	issEl, err := i.issuer.ToASN1()
	if err != nil {
		return nil, err
	}
	sigSeq, err := i.signature.ToASN1()
	if err != nil {
		return nil, err
	}
	attrElems := make([]asn1.Element, len(i.attributes))
	for j, a := range i.attributes {
		aSeq, err := a.ToASN1()
		if err != nil {
			return nil, err
		}
		attrElems[j] = aSeq
	}
	elems := []asn1.Element{
		asn1.NewInteger(int64(i.version)),
		hSeq,
		issEl,
		sigSeq,
		asn1.NewIntegerBig(i.serialNumber),
		i.validity.ToASN1(),
		asn1.NewSequence(attrElems...),
	}
	if i.issuerUniqueID != nil {
		elems = append(elems, i.issuerUniqueID)
	}
	if i.extensions != nil && i.extensions.Len() > 0 {
		eSeq, err := i.extensions.ToASN1()
		if err != nil {
			return nil, err
		}
		elems = append(elems, eSeq)
	}
	return asn1.NewSequence(elems...), nil
}

// Sign signs i with privKey using algo and returns an AttributeCertificate.
func (i *AttributeCertificateInfo) Sign(
	algo *cryptotypes.AlgorithmIdentifier,
	privKey *cryptotypes.PrivateKeyInfo,
	engine cryptotypes.Crypto,
) (*AttributeCertificate, error) {
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	cp := *i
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
	return &AttributeCertificate{
		info:     &cp,
		sigAlgo:  algo,
		sig:      sig,
		tbsDER:   tbsDER,
		outerDER: outerDER,
	}, nil
}

// AttributeCertificate represents a signed RFC 5755 Attribute Certificate.
//
// PHP equivalent: SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate.
type AttributeCertificate struct {
	info     *AttributeCertificateInfo
	sigAlgo  *cryptotypes.AlgorithmIdentifier
	sig      *cryptotypes.Signature
	tbsDER   []byte
	outerDER []byte
}

// AttributeCertificateFromDER decodes an AttributeCertificate from DER bytes.
func AttributeCertificateFromDER(der []byte) (*AttributeCertificate, error) {
	return AttributeCertificateFromDERWithLimits(der, asn1.DefaultLimits())
}

// AttributeCertificateFromDERWithLimits decodes an AttributeCertificate within limits.
func AttributeCertificateFromDERWithLimits(der []byte, limits asn1.Limits) (*AttributeCertificate, error) {
	env, err := decodeSignedDEREnvelope(der, limits, ErrInvalidAttributeCert)
	if err != nil {
		return nil, err
	}
	info, err := AttributeCertificateInfoFromASN1(env.tbsSeq)
	if err != nil {
		return nil, err
	}
	if info.signature.OID() != env.sigAlgo.OID() || !bytes.Equal(info.signatureRawDER, env.sigAlgoDER) {
		return nil, fmt.Errorf("%w: signature algorithm mismatch between outer AC and acinfo", ErrInvalidAttributeCert)
	}
	return &AttributeCertificate{
		info:     info,
		sigAlgo:  env.sigAlgo,
		sig:      env.sig,
		tbsDER:   env.tbsDER,
		outerDER: env.outerDER,
	}, nil
}

// AttributeCertificateFromPEM decodes an AttributeCertificate from an ATTRIBUTE CERTIFICATE PEM block.
func AttributeCertificateFromPEM(p *pem.PEM) (*AttributeCertificate, error) {
	if p == nil || p.Type() != pem.TypeAttributeCertificate {
		return nil, fmt.Errorf("%w: expected ATTRIBUTE CERTIFICATE PEM block", ErrInvalidAttributeCert)
	}
	return AttributeCertificateFromDER(p.Data())
}

func (a *AttributeCertificate) Info() *AttributeCertificateInfo { return a.info }
func (a *AttributeCertificate) SignatureAlgorithm() *cryptotypes.AlgorithmIdentifier {
	return a.sigAlgo
}
func (a *AttributeCertificate) SignatureValue() *cryptotypes.Signature { return a.sig }

func (a *AttributeCertificate) ToDER() ([]byte, error) {
	if len(a.outerDER) > 0 {
		return bytes.Clone(a.outerDER), nil
	}
	seq, err := a.info.ToASN1()
	if err != nil {
		return nil, err
	}
	algoSeq, err := a.sigAlgo.ToASN1()
	if err != nil {
		return nil, err
	}
	return asn1.NewSequence(seq, algoSeq, a.sig.BitString()).ToDER()
}

func (a *AttributeCertificate) ToPEM() (*pem.PEM, error) {
	der, err := a.ToDER()
	if err != nil {
		return nil, err
	}
	return pem.New(pem.TypeAttributeCertificate, der), nil
}

func (a *AttributeCertificate) IsHeldBy(cert *Certificate) (bool, error) {
	return a.info.Holder().Identifies(cert)
}

func (a *AttributeCertificate) IsIssuedBy(cert *Certificate) (bool, error) {
	return a.info.Issuer().Identifies(cert)
}

func (a *AttributeCertificate) Verify(pubKey *cryptotypes.PublicKeyInfo, engine cryptotypes.Crypto) (bool, error) {
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	tbsDER := a.tbsDER
	if len(tbsDER) == 0 {
		seq, err := a.info.ToASN1()
		if err != nil {
			return false, err
		}
		tbsDER, err = seq.ToDER()
		if err != nil {
			return false, err
		}
	}
	return engine.Verify(tbsDER, a.sig, pubKey, a.sigAlgo)
}

// ACValidationConfig configures RFC 5755 §5 Attribute Certificate validation.
//
// PHP equivalent: SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidationConfig.
type ACValidationConfig struct {
	// ObjectDigestInfoChecked additionally checks holder digests. Off by default.
	ObjectDigestInfoChecked      bool
	HolderPath                   *CertificationPath
	IssuerPath                   *CertificationPath
	PathConfig                   *PathValidationConfig
	EvaluationTime               time.Time
	TrustedAttributeAuthorities  *CertificateBundle
	Targets                      []Target
	AdditionalCriticalExtensions []string
}

// ValidateAttributeCertificate validates ac against cfg per RFC 5755 §5.
//
// PHP equivalent: SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidator::validate().
func ValidateAttributeCertificate(ac *AttributeCertificate, cfg ACValidationConfig, engine cryptotypes.Crypto) error {
	if ac == nil {
		return fmt.Errorf("%w: nil attribute certificate", ErrACValidation)
	}
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	evalTime := cfg.EvaluationTime
	if evalTime.IsZero() {
		evalTime = time.Now().UTC()
	}
	pathCfg := cfg.PathConfig
	if pathCfg == nil {
		pathCfg = DefaultPathValidationConfig()
	}
	pathCfg = pathCfg.WithDateTime(evalTime)
	// 1. Validate holder certification path and holder identity.
	if cfg.HolderPath == nil {
		return fmt.Errorf("%w: holder certification path is required", ErrACValidation)
	}
	holderRes, err := cfg.HolderPath.Validate(pathCfg, engine)
	if err != nil {
		return fmt.Errorf("%w: holder path invalid: %v", ErrACValidation, err)
	}
	if d := ac.Info().Holder().ObjectDigestInfo; cfg.ObjectDigestInfoChecked && d != nil && !d.IdentifiesPKC(holderRes.Certificate()) {
		return fmt.Errorf("%w: holder digest mismatch", ErrACValidation)
	}
	held, err := ac.IsHeldBy(holderRes.Certificate())
	if err != nil || !held {
		return fmt.Errorf("%w: attribute certificate is not held by holder certificate", ErrACValidation)
	}
	// 2. Validate issuer (AA) certification path and issuer identity.
	if cfg.IssuerPath == nil {
		return fmt.Errorf("%w: issuer certification path is required", ErrACValidation)
	}
	issuerRes, err := cfg.IssuerPath.Validate(pathCfg, engine)
	if err != nil {
		return fmt.Errorf("%w: issuer path invalid: %v", ErrACValidation, err)
	}
	aaCert := issuerRes.Certificate()
	issued, err := ac.IsIssuedBy(aaCert)
	if err != nil || !issued {
		return fmt.Errorf("%w: attribute certificate was not issued by issuer certificate", ErrACValidation)
	}
	// 3. Enforce trusted attribute authorities list if configured (RFC 5755 §5 check 4).
	if cfg.TrustedAttributeAuthorities != nil && !cfg.TrustedAttributeAuthorities.Contains(aaCert) {
		return fmt.Errorf("%w: issuer is not in trusted attribute authorities", ErrACValidation)
	}
	// 4. Verify AA profile: must NOT be a CA (RFC 5755 §4.5), and if keyUsage is present must allow signing.
	if bc, ok := aaCert.TBSCertificate().Extensions().BasicConstraints(); ok && bc.IsCA() {
		return fmt.Errorf("%w: attribute authority certificate must not have cA=true", ErrACValidation)
	}
	if ku, ok := aaCert.TBSCertificate().Extensions().KeyUsage(); ok {
		if !ku.IsDigitalSignature() && !ku.IsNonRepudiation() {
			return fmt.Errorf("%w: attribute authority keyUsage does not permit signing", ErrACValidation)
		}
	}
	// 5. Enforce signature algorithm and issuer key strength policy, then verify AC signature.
	if err := checkSignaturePolicy(ac.SignatureAlgorithm(), aaCert.TBSCertificate().SubjectPublicKeyInfo(), pathCfg); err != nil {
		return fmt.Errorf("%w: %v", ErrACValidation, err)
	}
	ok, err := ac.Verify(aaCert.TBSCertificate().SubjectPublicKeyInfo(), engine)
	if err != nil || !ok {
		return fmt.Errorf("%w: attribute certificate signature verification failed", ErrACValidation)
	}
	// 6. Check AC validity period.
	if evalTime.Before(ac.Info().Validity().NotBefore) {
		return fmt.Errorf("%w: attribute certificate validity period has not started", ErrACValidation)
	}
	if evalTime.After(ac.Info().Validity().NotAfter) {
		return fmt.Errorf("%w: attribute certificate has expired", ErrACValidation)
	}
	// 7. Check TargetInformation if present.
	if ti, ok := ac.Info().Extensions().TargetInformation(); ok {
		if !matchesAnyTargetGroup(ti, cfg.Targets) {
			return fmt.Errorf("%w: attribute certificate target does not match", ErrACValidation)
		}
	}
	// 8. Check critical extensions.
	for _, ext := range ac.Info().Extensions().All() {
		if !ext.Critical() {
			continue
		}
		if ext.OID() == OIDExtTargetInformation || ext.OID() == OIDExtNoRevocationAvailable {
			continue
		}
		if slices.Contains(cfg.AdditionalCriticalExtensions, ext.OID()) {
			continue
		}
		return fmt.Errorf("%w: unrecognized critical extension %s", ErrACValidation, ext.OID())
	}
	return nil
}

func sameTargetName(a, b *GeneralName) bool {
	if a.Tag() != b.Tag() {
		return false
	}
	x, err := a.ToASN1()
	if err != nil {
		return false
	}
	y, err := b.ToASN1()
	if err != nil {
		return false
	}
	left, err := x.ToDER()
	if err != nil {
		return false
	}
	right, err := y.ToDER()
	return err == nil && bytes.Equal(left, right)
}

func matchesAnyTargetGroup(ti *TargetInformationExtension, configured []Target) bool {
	if ti == nil || len(ti.Groups()) == 0 {
		return false
	}
	for _, group := range ti.Groups() {
		for _, want := range group {
			for _, have := range configured {
				if want.Type == have.Type && want.Name != nil && have.Name != nil &&
					sameTargetName(want.Name, have.Name) {
					return true
				}
			}
		}
	}
	return false
}

// IdentifiesPKC checks the digest of the holder's SPKI or entire certificate.
func (o *ObjectDigestInfo) IdentifiesPKC(cert *Certificate) bool {
	if o == nil || cert == nil || o.OtherObjectTypeID != "" || o.ObjectDigest == nil || o.DigestAlgorithm == nil || o.ObjectDigest.UnusedBits() != 0 {
		return false
	}
	hash := map[string]crypto.Hash{cryptotypes.OIDSHA1: crypto.SHA1, cryptotypes.OIDSHA224: crypto.SHA224, cryptotypes.OIDSHA256: crypto.SHA256, cryptotypes.OIDSHA384: crypto.SHA384, cryptotypes.OIDSHA512: crypto.SHA512}[o.DigestAlgorithm.OID()]
	if !hash.Available() {
		return false
	}
	var data []byte
	var err error
	switch o.DigestedObjectType {
	case 0:
		data, err = cert.TBSCertificate().SubjectPublicKeyInfo().ToDER()
	case 1:
		data, err = cert.ToDER()
	default:
		return false
	}
	if err != nil {
		return false
	}
	h := hash.New()
	h.Write(data)
	return subtle.ConstantTimeCompare(h.Sum(nil), o.ObjectDigest.Bytes()) == 1
}
