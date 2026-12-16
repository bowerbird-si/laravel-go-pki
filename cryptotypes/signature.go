// Ported from spomky-labs/pki-framework 1.6.4 (MIT).

package cryptotypes

import (
	"bytes"
	"fmt"
	"math/big"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
)

// MaxECSignatureDERLength matches upstream ECSignature::MAX_DER_LENGTH (173),
// sufficient for curves up to 660 bits while bounding untrusted ASN.1 input.
const MaxECSignatureDERLength = 173

// Signature represents a cryptographic signature value encoded as a BIT STRING
// (RSA, ECDSA, Ed25519, Ed448, or generic).
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\Signature\Signature and subclasses.
type Signature struct {
	algo *AlgorithmIdentifier
	raw  []byte
	r    *big.Int // populated for ECDSA signatures
	s    *big.Int // populated for ECDSA signatures
}

// SignatureFromData validates and constructs a Signature for the given
// signature bytes and signature algorithm identifier.
//
// PHP equivalent: Signature::fromSignatureData().
func SignatureFromData(data []byte, algo *AlgorithmIdentifier) (*Signature, error) {
	if algo == nil {
		return nil, fmt.Errorf("%w: nil signature algorithm", ErrInvalidSignature)
	}
	switch algo.OID() {
	case OIDMD2WithRSAEncryption, OIDMD4WithRSAEncryption, OIDMD5WithRSAEncryption,
		OIDSHA1WithRSAEncryption, OIDSHA224WithRSAEncryption, OIDSHA256WithRSAEncryption,
		OIDSHA384WithRSAEncryption, OIDSHA512WithRSAEncryption:
		return &Signature{algo: algo, raw: bytes.Clone(data)}, nil
	case OIDECDSAWithSHA1, OIDECDSAWithSHA224, OIDECDSAWithSHA256,
		OIDECDSAWithSHA384, OIDECDSAWithSHA512:
		r, s, err := decodeStrictECSignature(data)
		if err != nil {
			return nil, err
		}
		return &Signature{algo: algo, raw: bytes.Clone(data), r: r, s: s}, nil
	case OIDEd25519:
		if len(data) != 64 {
			return nil, fmt.Errorf("%w: Ed25519 signature must be 64 bytes, got %d", ErrInvalidSignature, len(data))
		}
		return &Signature{algo: algo, raw: bytes.Clone(data)}, nil
	case OIDEd448:
		if len(data) != 114 {
			return nil, fmt.Errorf("%w: Ed448 signature must be 114 bytes, got %d", ErrInvalidSignature, len(data))
		}
		return &Signature{algo: algo, raw: bytes.Clone(data)}, nil
	default:
		return &Signature{algo: algo, raw: bytes.Clone(data)}, nil
	}
}

// NewECSignature builds a canonical DER-encoded ECDSA signature from r and s.
//
// PHP equivalent: ECSignature::create().
func NewECSignature(r, s *big.Int, algo *AlgorithmIdentifier) (*Signature, error) {
	if r == nil || s == nil || r.Sign() <= 0 || s.Sign() <= 0 {
		return nil, fmt.Errorf("%w: ECDSA r and s must be positive integers", ErrInvalidSignature)
	}
	seq := asn1.NewSequence(asn1.NewIntegerBig(r), asn1.NewIntegerBig(s))
	der, err := seq.ToDER()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return &Signature{
		algo: algo,
		raw:  der,
		r:    new(big.Int).Set(r),
		s:    new(big.Int).Set(s),
	}, nil
}

func decodeStrictECSignature(data []byte) (*big.Int, *big.Int, error) {
	if len(data) == 0 || len(data) > MaxECSignatureDERLength {
		return nil, nil, fmt.Errorf("%w: ECDSA signature length %d out of range", ErrInvalidSignature, len(data))
	}
	u, err := asn1.FromDERExact(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid ECDSA DER: %v", ErrInvalidSignature, err)
	}
	seq, err := u.AsSequence()
	if err != nil || seq.Len() != 2 {
		return nil, nil, fmt.Errorf("%w: ECDSA signature must be a 2-element SEQUENCE", ErrInvalidSignature)
	}
	el0, _ := seq.At(0)
	rInt, err := el0.AsInteger()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid ECDSA r: %v", ErrInvalidSignature, err)
	}
	el1, _ := seq.At(1)
	sInt, err := el1.AsInteger()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid ECDSA s: %v", ErrInvalidSignature, err)
	}
	r := rInt.BigInt()
	s := sInt.BigInt()
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return nil, nil, fmt.Errorf("%w: ECDSA r and s must be positive", ErrInvalidSignature)
	}
	// Verify canonical DER round-trip (matches upstream ECSignature::fromDER).
	canonical, err := asn1.NewSequence(asn1.NewIntegerBig(r), asn1.NewIntegerBig(s)).ToDER()
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, nil, fmt.Errorf("%w: non-canonical ECDSA signature DER", ErrInvalidSignature)
	}
	return r, s, nil
}

// Bytes returns a copy of the raw signature bytes.
func (s *Signature) Bytes() []byte {
	if s == nil {
		return nil
	}
	return bytes.Clone(s.raw)
}

// BitString returns the signature as an ASN.1 BIT STRING with 0 unused bits.
//
// PHP equivalent: Signature::bitString().
func (s *Signature) BitString() *asn1.BitString {
	return asn1.NewBitString(s.raw, 0)
}

// Algorithm returns the signature's algorithm identifier.
func (s *Signature) Algorithm() *AlgorithmIdentifier {
	if s == nil {
		return nil
	}
	return s.algo
}

// R returns the ECDSA r component if s is an ECDSA signature.
func (s *Signature) R() *big.Int {
	if s == nil || s.r == nil {
		return nil
	}
	return new(big.Int).Set(s.r)
}

// S returns the ECDSA s component if s is an ECDSA signature.
func (s *Signature) S() *big.Int {
	if s == nil || s.s == nil {
		return nil
	}
	return new(big.Int).Set(s.s)
}
