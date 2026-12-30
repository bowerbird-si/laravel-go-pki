// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package x509

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/pem"
	"github.com/bowerbird-si/laravel-go-pki/x501"
)

// PKCS#9 extensionRequest attribute OID (1.2.840.113549.1.9.14).
const OIDExtensionRequest = "1.2.840.113549.1.9.14"

// CSRVersion1 is the only PKCS#10 CertificationRequestInfo version (0).
const CSRVersion1 = 0

// CertificationRequestInfo represents PKCS#10 CertificationRequestInfo (RFC 2986 §4.1).
//
// PHP equivalent: SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo.
type CertificationRequestInfo struct {
	version       int
	subject       *x501.Name
	subjectPKInfo *cryptotypes.PublicKeyInfo
	attributes    []*x501.Attribute
}

// NewCertificationRequestInfo creates a PKCS#10 v1 CertificationRequestInfo.
func NewCertificationRequestInfo(subject *x501.Name, subjectPKInfo *cryptotypes.PublicKeyInfo) *CertificationRequestInfo {
	return &CertificationRequestInfo{
		version:       CSRVersion1,
		subject:       subject,
		subjectPKInfo: subjectPKInfo,
	}
}

// CertificationRequestInfoFromASN1 decodes CertificationRequestInfo from SEQUENCE.
func CertificationRequestInfoFromASN1(seq *asn1.Sequence) (*CertificationRequestInfo, error) {
	if seq == nil || seq.Len() < 3 {
		return nil, fmt.Errorf("%w: CertificationRequestInfo must have at least 3 elements", ErrInvalidCSR)
	}
	if err := seq.AssertUniqueTagged("CertificationRequestInfo"); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCSR, err)
	}
	if err := seq.AssertTaggedFields("CertificationRequestInfo", 3, 0); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCSR, err)
	}
	el0, _ := seq.At(0)
	verInt, err := el0.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid version: %v", ErrInvalidCSR, err)
	}
	ver, err := verInt.Int()
	if err != nil || ver != CSRVersion1 {
		return nil, fmt.Errorf("%w: unsupported CSR version %d", ErrInvalidCSR, ver)
	}
	el1, _ := seq.At(1)
	subSeq, err := el1.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subject: %v", ErrInvalidCSR, err)
	}
	subject, err := x501.NameFromASN1(subSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subject: %v", ErrInvalidCSR, err)
	}
	el2, _ := seq.At(2)
	spkiSeq, err := el2.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subjectPKInfo: %v", ErrInvalidCSR, err)
	}
	spki, err := cryptotypes.PublicKeyInfoFromASN1(spkiSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCSR, err)
	}
	info := &CertificationRequestInfo{
		version:       ver,
		subject:       subject,
		subjectPKInfo: spki,
	}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp, err := t0.Implicit(asn1.TagSet)
		if err != nil {
			return nil, fmt.Errorf("%w: attributes: %v", ErrInvalidCSR, err)
		}
		attrSet, err := imp.AsSet()
		if err != nil {
			return nil, fmt.Errorf("%w: attributes: %v", ErrInvalidCSR, err)
		}
		for _, el := range attrSet.Elements() {
			aSeq, err := el.AsSequence()
			if err != nil {
				return nil, fmt.Errorf("%w: attribute: %v", ErrInvalidCSR, err)
			}
			attr, err := x501.AttributeFromASN1(aSeq)
			if err != nil {
				return nil, fmt.Errorf("%w: attribute: %v", ErrInvalidCSR, err)
			}
			info.attributes = append(info.attributes, attr)
		}
	}
	if _, err := info.ExtensionRequest(); err != nil {
		return nil, err
	}
	return info, nil
}

func (i *CertificationRequestInfo) Version() int        { return i.version }
func (i *CertificationRequestInfo) Subject() *x501.Name { return i.subject }
func (i *CertificationRequestInfo) SubjectPublicKeyInfo() *cryptotypes.PublicKeyInfo {
	return i.subjectPKInfo
}
func (i *CertificationRequestInfo) Attributes() []*x501.Attribute { return slices.Clone(i.attributes) }

// WithExtensionRequest returns a copy carrying a PKCS#9 extensionRequest attribute.
func (i *CertificationRequestInfo) WithExtensionRequest(exts *Extensions) (*CertificationRequestInfo, error) {
	if exts == nil || exts.Len() == 0 {
		return nil, fmt.Errorf("%w: extensionRequest requires at least one extension", ErrInvalidCSR)
	}
	extSeq, err := exts.ToASN1()
	if err != nil {
		return nil, err
	}
	at, err := x501.AttributeTypeFromOID(OIDExtensionRequest)
	if err != nil {
		return nil, err
	}
	av, err := x501.NewAttributeValue(OIDExtensionRequest, extSeq)
	if err != nil {
		return nil, err
	}
	attr := x501.NewAttribute(at, av)
	cp := *i
	var filtered []*x501.Attribute
	for _, a := range i.attributes {
		if a.Type().OID() != OIDExtensionRequest {
			filtered = append(filtered, a)
		}
	}
	cp.attributes = append(filtered, attr)
	return &cp, nil
}

// ExtensionRequest extracts the requested X.509 extensions if present.
func (i *CertificationRequestInfo) ExtensionRequest() (*Extensions, error) {
	var exts *Extensions
	for _, a := range i.attributes {
		if a.Type().OID() != OIDExtensionRequest {
			continue
		}
		if exts != nil || len(a.Values()) != 1 {
			return nil, fmt.Errorf("%w: expected one extensionRequest with one value", ErrInvalidCSR)
		}
		first, err := a.First()
		if err != nil {
			return nil, fmt.Errorf("%w: missing extensionRequest value", ErrInvalidCSR)
		}
		seq, err := asn1.Wrap(first.Element()).AsSequence()
		if err != nil {
			return nil, fmt.Errorf("%w: extensionRequest value must be a sequence", ErrInvalidCSR)
		}
		exts, err = ExtensionsFromASN1(seq)
		if err != nil || exts.Len() == 0 {
			return nil, fmt.Errorf("%w: invalid or empty extensionRequest sequence", ErrInvalidCSR)
		}
	}
	return exts, nil
}

// ToASN1 encodes i as an ASN.1 SEQUENCE.
func (i *CertificationRequestInfo) ToASN1() (*asn1.Sequence, error) {
	subSeq, err := i.subject.ToASN1()
	if err != nil {
		return nil, err
	}
	spkiSeq, err := i.subjectPKInfo.ToASN1()
	if err != nil {
		return nil, err
	}
	attrElems := make([]asn1.Element, 0, len(i.attributes))
	for _, a := range i.attributes {
		aSeq, err := a.ToASN1()
		if err != nil {
			return nil, err
		}
		attrElems = append(attrElems, aSeq)
	}
	attrSet, err := asn1.NewSet(attrElems...).SortedSetOf()
	if err != nil {
		return nil, err
	}
	return asn1.NewSequence(
		asn1.NewInteger(int64(i.version)),
		subSeq,
		spkiSeq,
		asn1.NewImplicitlyTagged(0, attrSet),
	), nil
}

// Sign signs i with privKey using algo and returns a CertificationRequest.
//
// PHP equivalent: CertificationRequestInfo::sign().
func (i *CertificationRequestInfo) Sign(
	algo *cryptotypes.AlgorithmIdentifier,
	privKey *cryptotypes.PrivateKeyInfo,
	engine cryptotypes.Crypto,
) (*CertificationRequest, error) {
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	tbsSeq, err := i.ToASN1()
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
	return &CertificationRequest{
		info:     i,
		sigAlgo:  algo,
		sig:      sig,
		tbsDER:   tbsDER,
		outerDER: outerDER,
	}, nil
}

// CertificationRequest represents a signed PKCS#10 CSR (RFC 2986 §4.2).
//
// PHP equivalent: SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest.
type CertificationRequest struct {
	info     *CertificationRequestInfo
	sigAlgo  *cryptotypes.AlgorithmIdentifier
	sig      *cryptotypes.Signature
	tbsDER   []byte
	outerDER []byte
}

// CertificationRequestFromDER decodes a CSR from DER bytes.
func CertificationRequestFromDER(der []byte) (*CertificationRequest, error) {
	return CertificationRequestFromDERWithLimits(der, asn1.DefaultLimits())
}

// CertificationRequestFromDERWithLimits decodes a CSR within limits.
func CertificationRequestFromDERWithLimits(der []byte, limits asn1.Limits) (*CertificationRequest, error) {
	env, err := decodeSignedDEREnvelope(der, limits, ErrInvalidCSR)
	if err != nil {
		return nil, err
	}
	info, err := CertificationRequestInfoFromASN1(env.tbsSeq)
	if err != nil {
		return nil, err
	}
	return &CertificationRequest{
		info:     info,
		sigAlgo:  env.sigAlgo,
		sig:      env.sig,
		tbsDER:   env.tbsDER,
		outerDER: env.outerDER,
	}, nil
}

// CertificationRequestFromPEM decodes a CSR from a CERTIFICATE REQUEST PEM block.
func CertificationRequestFromPEM(p *pem.PEM) (*CertificationRequest, error) {
	if p == nil || p.Type() != pem.TypeCertificateRequest {
		return nil, fmt.Errorf("%w: expected CERTIFICATE REQUEST PEM block", ErrInvalidCSR)
	}
	return CertificationRequestFromDER(p.Data())
}

func (c *CertificationRequest) Info() *CertificationRequestInfo { return c.info }
func (c *CertificationRequest) SignatureAlgorithm() *cryptotypes.AlgorithmIdentifier {
	return c.sigAlgo
}
func (c *CertificationRequest) SignatureValue() *cryptotypes.Signature { return c.sig }

// ToDER returns the exact DER encoding of c.
func (c *CertificationRequest) ToDER() ([]byte, error) {
	if len(c.outerDER) > 0 {
		return bytes.Clone(c.outerDER), nil
	}
	infoSeq, err := c.info.ToASN1()
	if err != nil {
		return nil, err
	}
	algoSeq, err := c.sigAlgo.ToASN1()
	if err != nil {
		return nil, err
	}
	return asn1.NewSequence(infoSeq, algoSeq, c.sig.BitString()).ToDER()
}

// ToPEM encodes c as a CERTIFICATE REQUEST PEM block.
func (c *CertificationRequest) ToPEM() (*pem.PEM, error) {
	der, err := c.ToDER()
	if err != nil {
		return nil, err
	}
	return pem.New(pem.TypeCertificateRequest, der), nil
}

// Verify verifies the CSR's proof-of-possession signature against its own
// SubjectPublicKeyInfo.
//
// PHP equivalent: CertificationRequest::verify().
func (c *CertificationRequest) Verify(engine cryptotypes.Crypto) (bool, error) {
	if engine == nil {
		engine = cryptotypes.DefaultCrypto()
	}
	tbsDER := c.tbsDER
	if len(tbsDER) == 0 {
		seq, err := c.info.ToASN1()
		if err != nil {
			return false, err
		}
		tbsDER, err = seq.ToDER()
		if err != nil {
			return false, err
		}
	}
	return engine.Verify(tbsDER, c.sig, c.info.SubjectPublicKeyInfo(), c.sigAlgo)
}
