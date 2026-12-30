// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

// Package cryptotypes implements ASN.1 cryptographic structures: algorithm
// identifiers, asymmetric public/private keys, signatures, and a stdlib-backed
// cryptographic engine.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes and SpomkyLabs\Pki\CryptoBridge.
package cryptotypes

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
)

// Sentinel errors returned by cryptographic structure parsing and operations.
var (
	ErrInvalidAlgorithm     = errors.New("cryptotypes: invalid algorithm identifier")
	ErrInvalidKey           = errors.New("cryptotypes: invalid key")
	ErrInvalidSignature     = errors.New("cryptotypes: invalid signature")
	ErrUnsupportedAlgorithm = errors.New("cryptotypes: unsupported algorithm")
	ErrAlgorithmKeyMismatch = errors.New("cryptotypes: signature algorithm does not support key algorithm")
	ErrCrypto               = errors.New("cryptotypes: cryptographic operation failed")
)

// Well-known algorithm identifier OIDs.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier::OID_*.
const (
	// Asymmetric algorithms.
	OIDRSAEncryption       = "1.2.840.113549.1.1.1"
	OIDRSASSAPSSEncryption = "1.2.840.113549.1.1.10"
	OIDECPublicKey         = "1.2.840.10045.2.1"
	OIDX25519              = "1.3.101.110"
	OIDX448                = "1.3.101.111"
	OIDEd25519             = "1.3.101.112"
	OIDEd448               = "1.3.101.113"

	// RSA signature algorithms.
	OIDMD2WithRSAEncryption    = "1.2.840.113549.1.1.2"
	OIDMD4WithRSAEncryption    = "1.2.840.113549.1.1.3"
	OIDMD5WithRSAEncryption    = "1.2.840.113549.1.1.4"
	OIDSHA1WithRSAEncryption   = "1.2.840.113549.1.1.5"
	OIDSHA256WithRSAEncryption = "1.2.840.113549.1.1.11"
	OIDSHA384WithRSAEncryption = "1.2.840.113549.1.1.12"
	OIDSHA512WithRSAEncryption = "1.2.840.113549.1.1.13"
	OIDSHA224WithRSAEncryption = "1.2.840.113549.1.1.14"

	// ECDSA signature algorithms.
	OIDECDSAWithSHA1   = "1.2.840.10045.4.1"
	OIDECDSAWithSHA224 = "1.2.840.10045.4.3.1"
	OIDECDSAWithSHA256 = "1.2.840.10045.4.3.2"
	OIDECDSAWithSHA384 = "1.2.840.10045.4.3.3"
	OIDECDSAWithSHA512 = "1.2.840.10045.4.3.4"

	// Block cipher algorithms.
	OIDDESCBC     = "1.3.14.3.2.7"
	OIDRC2CBC     = "1.2.840.113549.3.2"
	OIDDESEDE3CBC = "1.2.840.113549.3.7"
	OIDAES128CBC  = "2.16.840.1.101.3.4.1.2"
	OIDAES192CBC  = "2.16.840.1.101.3.4.1.22"
	OIDAES256CBC  = "2.16.840.1.101.3.4.1.42"

	// HMAC algorithms.
	OIDHMACWithSHA1   = "1.2.840.113549.2.7"
	OIDHMACWithSHA224 = "1.2.840.113549.2.8"
	OIDHMACWithSHA256 = "1.2.840.113549.2.9"
	OIDHMACWithSHA384 = "1.2.840.113549.2.10"
	OIDHMACWithSHA512 = "1.2.840.113549.2.11"

	// Message digest algorithms.
	OIDMD5    = "1.2.840.113549.2.5"
	OIDSHA1   = "1.3.14.3.2.26"
	OIDSHA224 = "2.16.840.1.101.3.4.2.4"
	OIDSHA256 = "2.16.840.1.101.3.4.2.1"
	OIDSHA384 = "2.16.840.1.101.3.4.2.2"
	OIDSHA512 = "2.16.840.1.101.3.4.2.3"
)

// Named elliptic curve OIDs.
//
// PHP equivalent: ECPublicKeyAlgorithmIdentifier::CURVE_*.
const (
	CurvePrime192v1 = "1.2.840.10045.3.1.1"
	CurvePrime192v2 = "1.2.840.10045.3.1.2"
	CurvePrime192v3 = "1.2.840.10045.3.1.3"
	CurvePrime239v1 = "1.2.840.10045.3.1.4"
	CurvePrime239v2 = "1.2.840.10045.3.1.5"
	CurvePrime239v3 = "1.2.840.10045.3.1.6"
	CurvePrime256v1 = "1.2.840.10045.3.1.7"
	CurveSecp112r1  = "1.3.132.0.6"
	CurveSecp112r2  = "1.3.132.0.7"
	CurveSecp128r1  = "1.3.132.0.28"
	CurveSecp128r2  = "1.3.132.0.29"
	CurveSecp160k1  = "1.3.132.0.9"
	CurveSecp160r1  = "1.3.132.0.8"
	CurveSecp160r2  = "1.3.132.0.30"
	CurveSecp192k1  = "1.3.132.0.31"
	CurveSecp224k1  = "1.3.132.0.32"
	CurveSecp224r1  = "1.3.132.0.33"
	CurveSecp256k1  = "1.3.132.0.10"
	CurveSecp384r1  = "1.3.132.0.34"
	CurveSecp521r1  = "1.3.132.0.35"
)

// CurveOrderBits maps named EC curve OIDs to their group order bit lengths
// (matching upstream ECPublicKeyAlgorithmIdentifier and SignaturePolicy).
var CurveOrderBits = map[string]int{
	CurvePrime192v1: 192,
	CurvePrime192v2: 192,
	CurvePrime192v3: 192,
	CurvePrime239v1: 239,
	CurvePrime239v2: 239,
	CurvePrime239v3: 239,
	CurvePrime256v1: 256,
	CurveSecp112r1:  112,
	CurveSecp112r2:  112,
	CurveSecp128r1:  128,
	CurveSecp128r2:  128,
	CurveSecp160k1:  160,
	CurveSecp160r1:  160,
	CurveSecp160r2:  160,
	CurveSecp192k1:  192,
	CurveSecp224k1:  224,
	CurveSecp224r1:  224,
	CurveSecp256k1:  256,
	CurveSecp384r1:  384,
	CurveSecp521r1:  521,
	// Additional curves from SignaturePolicy::EC_CURVE_ORDER_BITS:
	"1.2.840.10045.3.0.1":  163, // c2pnb163v1
	"1.2.840.10045.3.0.2":  163, // c2pnb163v2
	"1.2.840.10045.3.0.3":  163, // c2pnb163v3
	"1.2.840.10045.3.0.4":  176, // c2pnb176w1
	"1.2.840.10045.3.0.5":  191, // c2tnb191v1
	"1.2.840.10045.3.0.6":  191, // c2tnb191v2
	"1.2.840.10045.3.0.7":  191, // c2tnb191v3
	"1.2.840.10045.3.0.10": 208, // c2pnb208w1
	"1.2.840.10045.3.0.11": 239, // c2tnb239v1
	"1.2.840.10045.3.0.12": 239, // c2tnb239v2
	"1.2.840.10045.3.0.13": 239, // c2tnb239v3
	"1.2.840.10045.3.0.16": 272, // c2pnb272w1
	"1.2.840.10045.3.0.17": 304, // c2pnb304w1
	"1.2.840.10045.3.0.18": 359, // c2tnb359v1
	"1.2.840.10045.3.0.19": 368, // c2pnb368w1
	"1.2.840.10045.3.0.20": 431, // c2tnb431r1
	"1.3.132.0.1":          163, // sect163k1
	"1.3.132.0.2":          163, // sect163r1
	"1.3.132.0.3":          239, // sect239k1
	"1.3.132.0.4":          113, // sect113r1
	"1.3.132.0.5":          113, // sect113r2
	"1.3.132.0.15":         163, // sect163r2
	"1.3.132.0.16":         283, // sect283k1
	"1.3.132.0.17":         283, // sect283r1
	"1.3.132.0.22":         131, // sect131r1
	"1.3.132.0.23":         131, // sect131r2
	"1.3.132.0.24":         193, // sect193r1
	"1.3.132.0.25":         193, // sect193r2
	"1.3.132.0.26":         233, // sect233k1
	"1.3.132.0.27":         233, // sect233r1
	"1.3.132.0.36":         409, // sect409k1
	"1.3.132.0.37":         409, // sect409r1
	"1.3.132.0.38":         571, // sect571k1
	"1.3.132.0.39":         571, // sect571r1
	// Brainpool curves (RFC 5639).
	"1.3.36.3.3.2.8.1.1.1":  160,
	"1.3.36.3.3.2.8.1.1.2":  160,
	"1.3.36.3.3.2.8.1.1.3":  192,
	"1.3.36.3.3.2.8.1.1.4":  192,
	"1.3.36.3.3.2.8.1.1.5":  224,
	"1.3.36.3.3.2.8.1.1.6":  224,
	"1.3.36.3.3.2.8.1.1.7":  256,
	"1.3.36.3.3.2.8.1.1.8":  256,
	"1.3.36.3.3.2.8.1.1.9":  320,
	"1.3.36.3.3.2.8.1.1.10": 320,
	"1.3.36.3.3.2.8.1.1.11": 384,
	"1.3.36.3.3.2.8.1.1.12": 384,
	"1.3.36.3.3.2.8.1.1.13": 512,
	"1.3.36.3.3.2.8.1.1.14": 512,
	// SM2.
	"1.2.156.10197.1.301": 256,
}

var algorithmNames = map[string]string{
	OIDRSAEncryption:       "rsaEncryption",
	OIDRSASSAPSSEncryption: "rsassaPss",
	OIDECPublicKey:         "ecPublicKey",
	OIDX25519:              "id-X25519",
	OIDX448:                "id-X448",
	OIDEd25519:             "id-Ed25519",
	OIDMLDSA44:             "id-ml-dsa-44", OIDMLDSA65: "id-ml-dsa-65", OIDMLDSA87: "id-ml-dsa-87",
	OIDEd448:                   "id-Ed448",
	OIDMD2WithRSAEncryption:    "md2WithRSAEncryption",
	OIDMD4WithRSAEncryption:    "md4WithRSAEncryption",
	OIDMD5WithRSAEncryption:    "md5WithRSAEncryption",
	OIDSHA1WithRSAEncryption:   "sha1WithRSAEncryption",
	OIDSHA224WithRSAEncryption: "sha224WithRSAEncryption",
	OIDSHA256WithRSAEncryption: "sha256WithRSAEncryption",
	OIDSHA384WithRSAEncryption: "sha384WithRSAEncryption",
	OIDSHA512WithRSAEncryption: "sha512WithRSAEncryption",
	OIDECDSAWithSHA1:           "ecdsa-with-SHA1",
	OIDECDSAWithSHA224:         "ecdsa-with-SHA224",
	OIDECDSAWithSHA256:         "ecdsa-with-SHA256",
	OIDECDSAWithSHA384:         "ecdsa-with-SHA384",
	OIDECDSAWithSHA512:         "ecdsa-with-SHA512",
	OIDDESCBC:                  "desCBC",
	OIDRC2CBC:                  "rc2-cbc",
	OIDDESEDE3CBC:              "des-EDE3-CBC",
	OIDAES128CBC:               "aes128-CBC",
	OIDAES192CBC:               "aes192-CBC",
	OIDAES256CBC:               "aes256-CBC",
	OIDHMACWithSHA1:            "hmacWithSHA1",
	OIDHMACWithSHA224:          "hmacWithSHA224",
	OIDHMACWithSHA256:          "hmacWithSHA256",
	OIDHMACWithSHA384:          "hmacWithSHA384",
	OIDHMACWithSHA512:          "hmacWithSHA512",
	OIDMD5:                     "md5",
	OIDSHA1:                    "sha1",
	OIDSHA224:                  "sha224",
	OIDSHA256:                  "sha256",
	OIDSHA384:                  "sha384",
	OIDSHA512:                  "sha512",
}

// AlgorithmIdentifier represents an ASN.1 AlgorithmIdentifier SEQUENCE
// `{ algorithm OBJECT IDENTIFIER, parameters ANY DEFINED BY algorithm OPTIONAL }`.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier.
type AlgorithmIdentifier struct {
	oid        string
	params     *asn1.Unspecified
	namedCurve string
	iv         []byte
	rc2Bits    int
}

// NewAlgorithmIdentifier constructs a generic AlgorithmIdentifier with optional
// ASN.1 parameters.
//
// PHP equivalent: GenericAlgorithmIdentifier::create().
func NewAlgorithmIdentifier(oid string, params asn1.Element) (*AlgorithmIdentifier, error) {
	if _, err := asn1.NewObjectIdentifier(oid); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAlgorithm, err)
	}
	ai := &AlgorithmIdentifier{oid: oid}
	if params != nil {
		u := asn1.Wrap(params)
		ai.params = &u
	}
	if err := ai.validateKnownParams(); err != nil {
		return nil, err
	}
	return ai, nil
}

// RSAEncryption returns the rsaEncryption algorithm identifier with NULL parameters.
func RSAEncryption() *AlgorithmIdentifier {
	u := asn1.NewNull().Unspecified()
	return &AlgorithmIdentifier{oid: OIDRSAEncryption, params: &u}
}

// RSAPSS returns the rsassaPss encryption algorithm identifier (unrestricted key).
func RSAPSS() *AlgorithmIdentifier { return &AlgorithmIdentifier{oid: OIDRSASSAPSSEncryption} }

// ECPublicKeyAlg returns the ecPublicKey algorithm identifier for namedCurve OID.
func ECPublicKeyAlg(namedCurve string) (*AlgorithmIdentifier, error) {
	oidEl, err := asn1.NewObjectIdentifier(namedCurve)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid curve OID %q: %v", ErrInvalidAlgorithm, namedCurve, err)
	}
	u := oidEl.Unspecified()
	return &AlgorithmIdentifier{oid: OIDECPublicKey, params: &u, namedCurve: namedCurve}, nil
}

// Ed25519Alg returns the Ed25519 algorithm identifier (no parameters).
func Ed25519Alg() *AlgorithmIdentifier { return &AlgorithmIdentifier{oid: OIDEd25519} }

// Ed448Alg returns the Ed448 algorithm identifier (no parameters).
func Ed448Alg() *AlgorithmIdentifier { return &AlgorithmIdentifier{oid: OIDEd448} }

// X25519Alg returns the X25519 algorithm identifier (no parameters).
func X25519Alg() *AlgorithmIdentifier { return &AlgorithmIdentifier{oid: OIDX25519} }

// X448Alg returns the X448 algorithm identifier (no parameters).
func X448Alg() *AlgorithmIdentifier { return &AlgorithmIdentifier{oid: OIDX448} }

// SignatureAlgorithm returns a well-known signature AlgorithmIdentifier by OID.
// Matches PHP's AlgorithmIdentifier::create() defaults (NULL for RFC 3279 RSA,
// omitted for RFC 4055 SHA-2 RSA, ECDSA, and EdDSA).
func SignatureAlgorithm(oid string) (*AlgorithmIdentifier, error) {
	switch oid {
	case OIDMD2WithRSAEncryption, OIDMD4WithRSAEncryption, OIDMD5WithRSAEncryption,
		OIDSHA1WithRSAEncryption:
		u := asn1.NewNull().Unspecified()
		return &AlgorithmIdentifier{oid: oid, params: &u}, nil
	case OIDSHA224WithRSAEncryption, OIDSHA256WithRSAEncryption,
		OIDSHA384WithRSAEncryption, OIDSHA512WithRSAEncryption,
		OIDECDSAWithSHA1, OIDECDSAWithSHA224, OIDECDSAWithSHA256,
		OIDECDSAWithSHA384, OIDECDSAWithSHA512, OIDEd25519, OIDEd448, OIDMLDSA44, OIDMLDSA65, OIDMLDSA87:
		return &AlgorithmIdentifier{oid: oid}, nil
	default:
		return nil, fmt.Errorf("%w: unknown signature OID %q", ErrUnsupportedAlgorithm, oid)
	}
}

// SHA256WithRSA returns the sha256WithRSAEncryption algorithm identifier.
func SHA256WithRSA() *AlgorithmIdentifier {
	return &AlgorithmIdentifier{oid: OIDSHA256WithRSAEncryption}
}

// SHA384WithRSA returns the sha384WithRSAEncryption algorithm identifier.
func SHA384WithRSA() *AlgorithmIdentifier {
	return &AlgorithmIdentifier{oid: OIDSHA384WithRSAEncryption}
}

// SHA512WithRSA returns the sha512WithRSAEncryption algorithm identifier.
func SHA512WithRSA() *AlgorithmIdentifier {
	return &AlgorithmIdentifier{oid: OIDSHA512WithRSAEncryption}
}

// WithNullParams returns a copy of a with ASN.1 NULL parameters explicitly attached.
func (a *AlgorithmIdentifier) WithNullParams() *AlgorithmIdentifier {
	if a == nil {
		return nil
	}
	cp := *a
	u := asn1.NewNull().Unspecified()
	cp.params = &u
	return &cp
}

// SHA1WithRSA returns the sha1WithRSAEncryption algorithm identifier.
func SHA1WithRSA() *AlgorithmIdentifier {
	u := asn1.NewNull().Unspecified()
	return &AlgorithmIdentifier{oid: OIDSHA1WithRSAEncryption, params: &u}
}

// ECDSAWithSHA256 returns the ecdsa-with-SHA256 algorithm identifier.
func ECDSAWithSHA256() *AlgorithmIdentifier { return &AlgorithmIdentifier{oid: OIDECDSAWithSHA256} }

// ECDSAWithSHA384 returns the ecdsa-with-SHA384 algorithm identifier.
func ECDSAWithSHA384() *AlgorithmIdentifier { return &AlgorithmIdentifier{oid: OIDECDSAWithSHA384} }

// ECDSAWithSHA512 returns the ecdsa-with-SHA512 algorithm identifier.
func ECDSAWithSHA512() *AlgorithmIdentifier { return &AlgorithmIdentifier{oid: OIDECDSAWithSHA512} }

// HashAlgorithm returns a digest AlgorithmIdentifier by OID.
func HashAlgorithm(oid string) (*AlgorithmIdentifier, error) {
	switch oid {
	case OIDMD5:
		u := asn1.NewNull().Unspecified()
		return &AlgorithmIdentifier{oid: oid, params: &u}, nil
	case OIDSHA1, OIDSHA224, OIDSHA256, OIDSHA384, OIDSHA512:
		return &AlgorithmIdentifier{oid: oid}, nil
	default:
		return nil, fmt.Errorf("%w: unknown hash OID %q", ErrUnsupportedAlgorithm, oid)
	}
}

// HMACAlgorithm returns an HMAC PRF AlgorithmIdentifier by OID.
func HMACAlgorithm(oid string) (*AlgorithmIdentifier, error) {
	switch oid {
	case OIDHMACWithSHA1, OIDHMACWithSHA224, OIDHMACWithSHA256, OIDHMACWithSHA384, OIDHMACWithSHA512:
		u := asn1.NewNull().Unspecified()
		return &AlgorithmIdentifier{oid: oid, params: &u}, nil
	default:
		return nil, fmt.Errorf("%w: unknown HMAC OID %q", ErrUnsupportedAlgorithm, oid)
	}
}

// BlockCipher returns a CBC block cipher AlgorithmIdentifier with the given IV.
func BlockCipher(oid string, iv []byte) (*AlgorithmIdentifier, error) {
	var wantIV int
	switch oid {
	case OIDDESCBC, OIDDESEDE3CBC:
		wantIV = 8
	case OIDAES128CBC, OIDAES192CBC, OIDAES256CBC:
		wantIV = 16
	default:
		return nil, fmt.Errorf("%w: unknown cipher OID %q", ErrUnsupportedAlgorithm, oid)
	}
	if len(iv) != wantIV {
		return nil, fmt.Errorf("%w: IV length for %s must be %d, got %d", ErrInvalidAlgorithm, oid, wantIV, len(iv))
	}
	u := asn1.NewOctetString(iv).Unspecified()
	return &AlgorithmIdentifier{oid: oid, params: &u, iv: bytes.Clone(iv)}, nil
}

// RC2CBC returns an RC2-CBC AlgorithmIdentifier with effectiveKeyBits (40, 64, 128) and 8-byte IV.
func RC2CBC(effectiveKeyBits int, iv []byte) (*AlgorithmIdentifier, error) {
	if len(iv) != 8 {
		return nil, fmt.Errorf("%w: RC2-CBC IV must be 8 bytes, got %d", ErrInvalidAlgorithm, len(iv))
	}
	paramVer, ok := rc2BitsToParamVersion(effectiveKeyBits)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported RC2 effective key bits %d", ErrInvalidAlgorithm, effectiveKeyBits)
	}
	seq := asn1.NewSequence(asn1.NewInteger(int64(paramVer)), asn1.NewOctetString(iv))
	u := seq.Unspecified()
	return &AlgorithmIdentifier{oid: OIDRC2CBC, params: &u, iv: bytes.Clone(iv), rc2Bits: effectiveKeyBits}, nil
}

// AlgorithmIdentifierFromASN1 decodes an AlgorithmIdentifier from an ASN.1 SEQUENCE.
//
// PHP equivalent: AlgorithmIdentifier::fromASN1() / AlgorithmIdentifierFactory::parse().
func AlgorithmIdentifierFromASN1(seq *asn1.Sequence) (*AlgorithmIdentifier, error) {
	if seq == nil || seq.Len() < 1 || seq.Len() > 2 {
		return nil, fmt.Errorf("%w: AlgorithmIdentifier must have 1 or 2 elements", ErrInvalidAlgorithm)
	}
	first, err := seq.At(0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAlgorithm, err)
	}
	oidEl, err := first.AsObjectIdentifier()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAlgorithm, err)
	}
	oid := oidEl.OID()
	var params *asn1.Unspecified
	if seq.Len() == 2 {
		p, err := seq.At(1)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAlgorithm, err)
		}
		params = &p
	}
	ai := &AlgorithmIdentifier{oid: oid, params: params}
	if err := ai.validateKnownParams(); err != nil {
		return nil, err
	}
	return ai, nil
}

func (a *AlgorithmIdentifier) validateKnownParams() error {
	switch a.oid {
	case OIDRSASSAPSSEncryption:
		if a.params != nil {
			_, err := a.PSSParameters()
			return err
		}
	case OIDRSAEncryption,
		OIDMD2WithRSAEncryption, OIDMD4WithRSAEncryption, OIDMD5WithRSAEncryption, OIDSHA1WithRSAEncryption,
		OIDMD5, OIDHMACWithSHA1:
		if a.params == nil {
			return fmt.Errorf("%w: %s requires NULL parameters", ErrInvalidAlgorithm, a.Name())
		}
		if _, err := a.params.AsNull(); err != nil {
			return fmt.Errorf("%w: %s parameters must be NULL", ErrInvalidAlgorithm, a.Name())
		}
	case OIDSHA224WithRSAEncryption, OIDSHA256WithRSAEncryption, OIDSHA384WithRSAEncryption, OIDSHA512WithRSAEncryption,
		OIDSHA1, OIDSHA224, OIDSHA256, OIDSHA384, OIDSHA512,
		OIDHMACWithSHA224, OIDHMACWithSHA256, OIDHMACWithSHA384, OIDHMACWithSHA512:
		if a.params != nil {
			if _, err := a.params.AsNull(); err != nil {
				return fmt.Errorf("%w: %s parameters must be NULL or omitted", ErrInvalidAlgorithm, a.Name())
			}
		}
	case OIDECDSAWithSHA224, OIDECDSAWithSHA256, OIDECDSAWithSHA384, OIDECDSAWithSHA512:
		if a.params != nil {
			if _, err := a.params.AsNull(); err != nil {
				return ErrInvalidAlgorithm
			}
			a.params = nil
		}
	case OIDECDSAWithSHA1,
		OIDEd25519, OIDEd448, OIDX25519, OIDX448, OIDMLDSA44, OIDMLDSA65, OIDMLDSA87:
		if a.params != nil {
			return fmt.Errorf("%w: %s parameters must be omitted", ErrInvalidAlgorithm, a.Name())
		}
	case OIDECPublicKey:
		if a.params == nil {
			return fmt.Errorf("%w: ecPublicKey requires namedCurve OID parameter", ErrInvalidAlgorithm)
		}
		curve, err := a.params.AsObjectIdentifier()
		if err != nil {
			return fmt.Errorf("%w: ecPublicKey parameter must be namedCurve OID: %v", ErrInvalidAlgorithm, err)
		}
		a.namedCurve = curve.OID()
	case OIDDESCBC, OIDDESEDE3CBC:
		if a.params == nil {
			return fmt.Errorf("%w: %s requires 8-byte IV parameter", ErrInvalidAlgorithm, a.Name())
		}
		os, err := a.params.AsOctetString()
		if err != nil || len(os.Bytes()) != 8 {
			return fmt.Errorf("%w: %s requires 8-byte OCTET STRING IV", ErrInvalidAlgorithm, a.Name())
		}
		a.iv = os.Bytes()
	case OIDAES128CBC, OIDAES192CBC, OIDAES256CBC:
		if a.params == nil {
			return fmt.Errorf("%w: %s requires 16-byte IV parameter", ErrInvalidAlgorithm, a.Name())
		}
		os, err := a.params.AsOctetString()
		if err != nil || len(os.Bytes()) != 16 {
			return fmt.Errorf("%w: %s requires 16-byte OCTET STRING IV", ErrInvalidAlgorithm, a.Name())
		}
		a.iv = os.Bytes()
	case OIDRC2CBC:
		if a.params == nil {
			return fmt.Errorf("%w: rc2CBC requires parameters", ErrInvalidAlgorithm)
		}
		pseq, err := a.params.AsSequence()
		if err != nil {
			return fmt.Errorf("%w: rc2CBC parameters must be SEQUENCE", ErrInvalidAlgorithm)
		}
		if pseq.Len() == 1 {
			ivEl, err := pseq.At(0)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidAlgorithm, err)
			}
			os, err := ivEl.AsOctetString()
			if err != nil || len(os.Bytes()) != 8 {
				return fmt.Errorf("%w: rc2CBC IV must be 8 bytes", ErrInvalidAlgorithm)
			}
			a.rc2Bits = 32
			a.iv = os.Bytes()
		} else if pseq.Len() == 2 {
			verEl, _ := pseq.At(0)
			verInt, err := verEl.AsInteger()
			if err != nil {
				return fmt.Errorf("%w: rc2CBC parameter version must be INTEGER", ErrInvalidAlgorithm)
			}
			ver, err := verInt.Int()
			if err != nil {
				return fmt.Errorf("%w: rc2CBC parameter version overflow", ErrInvalidAlgorithm)
			}
			ivEl, _ := pseq.At(1)
			os, err := ivEl.AsOctetString()
			if err != nil || len(os.Bytes()) != 8 {
				return fmt.Errorf("%w: rc2CBC IV must be 8 bytes", ErrInvalidAlgorithm)
			}
			a.rc2Bits = rc2ParamVersionToBits(ver)
			a.iv = os.Bytes()
		} else {
			return fmt.Errorf("%w: rc2CBC parameters must have 1 or 2 elements", ErrInvalidAlgorithm)
		}
	}
	return nil
}

// OID returns the dotted object identifier string.
func (a *AlgorithmIdentifier) OID() string {
	if a == nil {
		return ""
	}
	return a.oid
}

// Name returns the human-readable algorithm name or its OID if unknown.
func (a *AlgorithmIdentifier) Name() string {
	if a == nil {
		return ""
	}
	if n, ok := algorithmNames[a.oid]; ok {
		return n
	}
	return a.oid
}

// HasParams reports whether the algorithm identifier carries ASN.1 parameters.
func (a *AlgorithmIdentifier) HasParams() bool {
	return a != nil && a.params != nil && a.params.IsValid()
}

// Params returns the raw ASN.1 parameters if present.
func (a *AlgorithmIdentifier) Params() (asn1.Unspecified, bool) {
	if !a.HasParams() {
		return asn1.Unspecified{}, false
	}
	return *a.params, true
}

// NamedCurve returns the elliptic curve OID for ecPublicKey identifiers.
func (a *AlgorithmIdentifier) NamedCurve() (string, error) {
	if a == nil || a.oid != OIDECPublicKey {
		return "", fmt.Errorf("%w: not an ecPublicKey algorithm identifier", ErrInvalidAlgorithm)
	}
	return a.namedCurve, nil
}

// IV returns a copy of the initialization vector for CBC cipher identifiers.
func (a *AlgorithmIdentifier) IV() ([]byte, error) {
	if a == nil || len(a.iv) == 0 {
		return nil, fmt.Errorf("%w: algorithm has no IV", ErrInvalidAlgorithm)
	}
	return bytes.Clone(a.iv), nil
}

// KeySize returns the symmetric key size in bytes for block cipher identifiers.
func (a *AlgorithmIdentifier) KeySize() (int, error) {
	if a == nil {
		return 0, ErrInvalidAlgorithm
	}
	switch a.oid {
	case OIDDESCBC:
		return 8, nil
	case OIDDESEDE3CBC:
		return 24, nil
	case OIDAES128CBC:
		return 16, nil
	case OIDAES192CBC:
		return 24, nil
	case OIDAES256CBC:
		return 32, nil
	case OIDRC2CBC:
		return (a.rc2Bits + 7) / 8, nil
	default:
		return 0, fmt.Errorf("%w: %s is not a block cipher", ErrInvalidAlgorithm, a.Name())
	}
}

// BlockSize returns the cipher block size in bytes for block cipher identifiers.
func (a *AlgorithmIdentifier) BlockSize() (int, error) {
	if a == nil {
		return 0, ErrInvalidAlgorithm
	}
	switch a.oid {
	case OIDDESCBC, OIDDESEDE3CBC, OIDRC2CBC:
		return 8, nil
	case OIDAES128CBC, OIDAES192CBC, OIDAES256CBC:
		return 16, nil
	default:
		return 0, fmt.Errorf("%w: %s is not a block cipher", ErrInvalidAlgorithm, a.Name())
	}
}

// EffectiveKeyBits returns the RC2 effective key bit length.
func (a *AlgorithmIdentifier) EffectiveKeyBits() int {
	if a == nil {
		return 0
	}
	return a.rc2Bits
}

// IsSignatureAlgorithm reports whether a is a recognized signature algorithm.
func (a *AlgorithmIdentifier) IsSignatureAlgorithm() bool {
	if a == nil {
		return false
	}
	switch a.oid {
	case OIDRSASSAPSSEncryption:
		return true
	case OIDMD2WithRSAEncryption, OIDMD4WithRSAEncryption, OIDMD5WithRSAEncryption,
		OIDSHA1WithRSAEncryption, OIDSHA224WithRSAEncryption, OIDSHA256WithRSAEncryption,
		OIDSHA384WithRSAEncryption, OIDSHA512WithRSAEncryption,
		OIDECDSAWithSHA1, OIDECDSAWithSHA224, OIDECDSAWithSHA256,
		OIDECDSAWithSHA384, OIDECDSAWithSHA512,
		OIDEd25519, OIDEd448, OIDMLDSA44, OIDMLDSA65, OIDMLDSA87:
		return true
	default:
		return false
	}
}

// SupportsKeyAlgorithm reports whether this signature algorithm can be used with
// a key carrying keyAlgo.
//
// PHP equivalent: SignatureAlgorithmIdentifier::supportsKeyAlgorithm().
func (a *AlgorithmIdentifier) SupportsKeyAlgorithm(keyAlgo *AlgorithmIdentifier) bool {
	if a == nil || keyAlgo == nil {
		return false
	}
	switch a.oid {
	case OIDRSASSAPSSEncryption:
		return keyAlgo.oid == OIDRSAEncryption || keyAlgo.oid == OIDRSASSAPSSEncryption
	case OIDMD2WithRSAEncryption, OIDMD4WithRSAEncryption, OIDMD5WithRSAEncryption,
		OIDSHA1WithRSAEncryption, OIDSHA224WithRSAEncryption, OIDSHA256WithRSAEncryption,
		OIDSHA384WithRSAEncryption, OIDSHA512WithRSAEncryption:
		return keyAlgo.oid == OIDRSAEncryption
	case OIDECDSAWithSHA1, OIDECDSAWithSHA224, OIDECDSAWithSHA256,
		OIDECDSAWithSHA384, OIDECDSAWithSHA512:
		return keyAlgo.oid == OIDECPublicKey
	case OIDMLDSA44, OIDMLDSA65, OIDMLDSA87:
		return a.oid == keyAlgo.oid
	case OIDEd25519:
		return keyAlgo.oid == OIDEd25519
	case OIDEd448:
		return keyAlgo.oid == OIDEd448
	default:
		return false
	}
}

// ToASN1 encodes a to an ASN.1 SEQUENCE.
func (a *AlgorithmIdentifier) ToASN1() (*asn1.Sequence, error) {
	if a == nil {
		return nil, ErrInvalidAlgorithm
	}
	oidEl, err := asn1.NewObjectIdentifier(a.oid)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAlgorithm, err)
	}
	if a.HasParams() {
		return asn1.NewSequence(oidEl, a.params.Element()), nil
	}
	return asn1.NewSequence(oidEl), nil
}

// ToDER encodes a to DER bytes.
func (a *AlgorithmIdentifier) ToDER() ([]byte, error) {
	seq, err := a.ToASN1()
	if err != nil {
		return nil, err
	}
	return seq.ToDER()
}

// Equal reports whether a and other have identical DER encodings.
func (a *AlgorithmIdentifier) Equal(other *AlgorithmIdentifier) bool {
	if a == nil || other == nil {
		return a == other
	}
	da, err1 := a.ToDER()
	db, err2 := other.ToDER()
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(da, db)
}

func rc2BitsToParamVersion(bits int) (int, bool) {
	switch bits {
	case 40:
		return 160, true
	case 64:
		return 120, true
	case 128:
		return 58, true
	default:
		if bits >= 256 {
			return bits, true
		}
		return 0, false
	}
}

func rc2ParamVersionToBits(ver int) int {
	switch ver {
	case 160:
		return 40
	case 120:
		return 64
	case 58:
		return 128
	default:
		if ver >= 256 {
			return ver
		}
		return ver
	}
}
