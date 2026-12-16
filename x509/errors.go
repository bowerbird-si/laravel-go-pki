// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

// Package x509 implements X.509 public key certificates, RFC 5280 extensions,
// PKCS#10 certification requests (CSRs), RFC 5755 attribute certificates,
// GeneralName types, and RFC 5280 certification path building and validation.
//
// PHP equivalent: SpomkyLabs\Pki\X509.
package x509

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
)

// Sentinel errors returned by X.509 parsing, building, and validation.
var (
	ErrInvalidGeneralName   = errors.New("x509: invalid GeneralName")
	ErrInvalidExtension     = errors.New("x509: invalid extension")
	ErrInvalidCertificate   = errors.New("x509: invalid certificate")
	ErrInvalidCSR           = errors.New("x509: invalid certification request")
	ErrInvalidAttributeCert = errors.New("x509: invalid attribute certificate")
	ErrPathBuilding         = errors.New("x509: certification path building failed")
	ErrPathValidation       = errors.New("x509: certification path validation failed")
	ErrACValidation         = errors.New("x509: attribute certificate validation failed")
	ErrNotFound             = errors.New("x509: item not found")
	ErrForbiddenExtension   = errors.New("x509: forbidden CSR extension")
)

// signedDEREnvelope holds the validated outer and TBS wire encodings of a
// signed ASN.1 structure (Certificate, CertificationRequest, AttributeCertificate),
// preventing re-encoding malleability on verify() and toDER().
//
// PHP equivalent: SpomkyLabs\Pki\X509\Feature\SignedDER.
type signedDEREnvelope struct {
	outerDER   []byte
	tbsDER     []byte
	tbsSeq     *asn1.Sequence
	sigAlgo    *cryptotypes.AlgorithmIdentifier
	sigAlgoDER []byte
	sig        *cryptotypes.Signature
}

func decodeSignedDEREnvelope(der []byte, limits asn1.Limits, errSentinel error) (*signedDEREnvelope, error) {
	u, err := asn1.FromDERExactWithLimits(der, limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSentinel, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSentinel, err)
	}
	if seq.HasIndefiniteLength() {
		return nil, fmt.Errorf("%w: indefinite length encoding is not allowed", errSentinel)
	}
	parts, err := asn1.ExplodeDER(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSentinel, err)
	}
	if len(parts) != 3 || seq.Len() != 3 {
		return nil, fmt.Errorf("%w: signed structure must have 3 elements", errSentinel)
	}
	el0, _ := seq.At(0)
	tbsSeq, err := el0.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid TBS structure: %v", errSentinel, err)
	}
	el1, _ := seq.At(1)
	algoSeq, err := el1.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid signatureAlgorithm: %v", errSentinel, err)
	}
	sigAlgo, err := cryptotypes.AlgorithmIdentifierFromASN1(algoSeq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSentinel, err)
	}
	el2, _ := seq.At(2)
	sigBits, err := el2.AsBitString()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid signatureValue: %v", errSentinel, err)
	}
	if sigBits.UnusedBits() != 0 {
		return nil, fmt.Errorf("%w: signatureValue bit string must have 0 unused bits", errSentinel)
	}
	sig, err := cryptotypes.SignatureFromData(sigBits.Bytes(), sigAlgo)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSentinel, err)
	}
	return &signedDEREnvelope{
		outerDER:   bytes.Clone(der),
		tbsDER:     parts[0],
		tbsSeq:     tbsSeq,
		sigAlgo:    sigAlgo,
		sigAlgoDER: parts[1],
		sig:        sig,
	}, nil
}
