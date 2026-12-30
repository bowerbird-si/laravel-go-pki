// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package cryptotypes

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	stdx509 "crypto/x509"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/sign/ed448"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/pem"
)

// PublicKeyInfo represents an X.509 SubjectPublicKeyInfo ASN.1 structure.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo.
type PublicKeyInfo struct {
	algo *AlgorithmIdentifier
	bits *asn1.BitString
}

// NewPublicKeyInfo constructs a SubjectPublicKeyInfo.
//
// PHP equivalent: PublicKeyInfo::create().
func NewPublicKeyInfo(algo *AlgorithmIdentifier, bits *asn1.BitString) (*PublicKeyInfo, error) {
	if algo == nil || bits == nil {
		return nil, fmt.Errorf("%w: algorithm and public key bits are required", ErrInvalidKey)
	}
	return &PublicKeyInfo{algo: algo, bits: bits}, nil
}

// PublicKeyInfoFromASN1 decodes SubjectPublicKeyInfo from an ASN.1 SEQUENCE.
func PublicKeyInfoFromASN1(seq *asn1.Sequence) (*PublicKeyInfo, error) {
	if seq == nil || seq.Len() != 2 {
		return nil, fmt.Errorf("%w: SubjectPublicKeyInfo must have 2 elements", ErrInvalidKey)
	}
	el0, _ := seq.At(0)
	algoSeq, err := el0.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	algo, err := AlgorithmIdentifierFromASN1(algoSeq)
	if err != nil {
		return nil, err
	}
	el1, _ := seq.At(1)
	bits, err := el1.AsBitString()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return &PublicKeyInfo{algo: algo, bits: bits}, nil
}

// PublicKeyInfoFromDER decodes SubjectPublicKeyInfo from DER bytes.
func PublicKeyInfoFromDER(der []byte) (*PublicKeyInfo, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return PublicKeyInfoFromASN1(seq)
}

// PublicKeyInfoFromPEM decodes SubjectPublicKeyInfo from a PUBLIC KEY or
// RSA PUBLIC KEY PEM block.
//
// PHP equivalent: PublicKeyInfo::fromPEM().
func PublicKeyInfoFromPEM(p *pem.PEM) (*PublicKeyInfo, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil PEM", ErrInvalidKey)
	}
	switch p.Type() {
	case pem.TypePublicKey:
		return PublicKeyInfoFromDER(p.Data())
	case pem.TypeRSAPublicKey:
		rk, err := RSAPublicKeyFromDER(p.Data())
		if err != nil {
			return nil, err
		}
		return rk.PublicKeyInfo()
	default:
		return nil, fmt.Errorf("%w: unsupported PEM type %q", ErrInvalidKey, p.Type())
	}
}

// PublicKeyInfoFromStdlib converts a Go standard library public key
// (*rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey) into a PublicKeyInfo.
func PublicKeyInfoFromStdlib(pub crypto.PublicKey) (*PublicKeyInfo, error) {
	der, err := stdx509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return PublicKeyInfoFromDER(der)
}

// AlgorithmIdentifier returns the key's algorithm identifier.
func (p *PublicKeyInfo) AlgorithmIdentifier() *AlgorithmIdentifier { return p.algo }

// PublicKeyData returns the raw SubjectPublicKey BIT STRING.
func (p *PublicKeyInfo) PublicKeyData() *asn1.BitString { return p.bits }

// ToASN1 encodes p as an ASN.1 SEQUENCE.
func (p *PublicKeyInfo) ToASN1() (*asn1.Sequence, error) {
	algoSeq, err := p.algo.ToASN1()
	if err != nil {
		return nil, err
	}
	return asn1.NewSequence(algoSeq, p.bits), nil
}

// ToDER encodes p as DER bytes.
func (p *PublicKeyInfo) ToDER() ([]byte, error) {
	seq, err := p.ToASN1()
	if err != nil {
		return nil, err
	}
	return seq.ToDER()
}

// ToPEM encodes p as a PUBLIC KEY PEM block.
func (p *PublicKeyInfo) ToPEM() (*pem.PEM, error) {
	der, err := p.ToDER()
	if err != nil {
		return nil, err
	}
	return pem.New(pem.TypePublicKey, der), nil
}

// KeyIdentifier computes the 20-byte RFC 5280 §4.2.1.2 (1) SHA-1 hash of the
// subjectPublicKey bit string octets.
//
// PHP equivalent: PublicKeyInfo::keyIdentifier().
func (p *PublicKeyInfo) KeyIdentifier() []byte {
	sum := sha1.Sum(p.bits.Bytes())
	return sum[:]
}

// KeyIdentifier64 computes the 8-byte RFC 5280 §4.2.1.2 (2) key identifier:
// 0100 followed by the least-significant 60 bits of the SHA-1 hash.
//
// PHP equivalent: PublicKeyInfo::keyIdentifier64().
func (p *PublicKeyInfo) KeyIdentifier64() []byte {
	sum := sha1.Sum(p.bits.Bytes())
	out := make([]byte, 8)
	copy(out, sum[12:20])
	out[0] = (out[0] & 0x0F) | 0x40
	return out
}

// RSAPublicKey parses the embedded PKCS#1 RSAPublicKey.
func (p *PublicKeyInfo) RSAPublicKey() (*RSAPublicKey, error) {
	if p.algo.OID() != OIDRSAEncryption && p.algo.OID() != OIDRSASSAPSSEncryption {
		return nil, fmt.Errorf("%w: expected rsaEncryption, got %s", ErrInvalidKey, p.algo.Name())
	}
	if p.bits.UnusedBits() != 0 {
		return nil, fmt.Errorf("%w: RSA public key bit string has unused bits", ErrInvalidKey)
	}
	return RSAPublicKeyFromDER(p.bits.Bytes())
}

// ECPublicKey parses the embedded EC public key point and curve OID.
func (p *PublicKeyInfo) ECPublicKey() (*ECPublicKey, error) {
	if p.algo.OID() != OIDECPublicKey {
		return nil, fmt.Errorf("%w: expected ecPublicKey, got %s", ErrInvalidKey, p.algo.Name())
	}
	if p.bits.UnusedBits() != 0 {
		return nil, fmt.Errorf("%w: EC public key bit string has unused bits", ErrInvalidKey)
	}
	curve, err := p.algo.NamedCurve()
	if err != nil {
		return nil, err
	}
	return NewECPublicKey(p.bits.Bytes(), curve)
}

// Ed25519PublicKey extracts the 32-byte Ed25519 public key.
func (p *PublicKeyInfo) Ed25519PublicKey() (ed25519.PublicKey, error) {
	if p.algo.OID() != OIDEd25519 {
		return nil, fmt.Errorf("%w: expected Ed25519, got %s", ErrInvalidKey, p.algo.Name())
	}
	raw := p.bits.Bytes()
	if p.bits.UnusedBits() != 0 || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: Ed25519 public key must be 32 bytes", ErrInvalidKey)
	}
	return ed25519.PublicKey(raw), nil
}

// Ed448PublicKey extracts the 57-byte Ed448 public key.
func (p *PublicKeyInfo) Ed448PublicKey() ([]byte, error) {
	if p.algo.OID() != OIDEd448 {
		return nil, fmt.Errorf("%w: expected Ed448, got %s", ErrInvalidKey, p.algo.Name())
	}
	raw := p.bits.Bytes()
	if p.bits.UnusedBits() != 0 || len(raw) != 57 {
		return nil, fmt.Errorf("%w: Ed448 public key must be 57 bytes", ErrInvalidKey)
	}
	return raw, nil
}

// X25519PublicKey extracts the 32-byte X25519 public key.
func (p *PublicKeyInfo) X25519PublicKey() ([]byte, error) {
	if p.algo.OID() != OIDX25519 {
		return nil, fmt.Errorf("%w: expected X25519, got %s", ErrInvalidKey, p.algo.Name())
	}
	raw := p.bits.Bytes()
	if p.bits.UnusedBits() != 0 || len(raw) != 32 {
		return nil, fmt.Errorf("%w: X25519 public key must be 32 bytes", ErrInvalidKey)
	}
	return raw, nil
}

// X448PublicKey extracts the 56-byte X448 public key.
func (p *PublicKeyInfo) X448PublicKey() ([]byte, error) {
	if p.algo.OID() != OIDX448 {
		return nil, fmt.Errorf("%w: expected X448, got %s", ErrInvalidKey, p.algo.Name())
	}
	raw := p.bits.Bytes()
	if p.bits.UnusedBits() != 0 || len(raw) != 56 {
		return nil, fmt.Errorf("%w: X448 public key must be 56 bytes", ErrInvalidKey)
	}
	return raw, nil
}

// StdlibPublicKey converts p to a Go standard library public key where supported.
func (p *PublicKeyInfo) StdlibPublicKey() (crypto.PublicKey, error) {
	der, err := p.ToDER()
	if err != nil {
		return nil, err
	}
	pub, err := stdx509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return pub, nil
}

// RSAPublicKey represents a PKCS#1 RSAPublicKey `{ modulus INTEGER, publicExponent INTEGER }`.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPublicKey.
type RSAPublicKey struct {
	modulus        *big.Int
	publicExponent *big.Int
}

// NewRSAPublicKey constructs an RSAPublicKey from modulus and exponent.
func NewRSAPublicKey(n, e *big.Int) (*RSAPublicKey, error) {
	if n == nil || e == nil || n.Sign() <= 0 || e.Sign() <= 0 {
		return nil, fmt.Errorf("%w: RSA modulus and exponent must be positive", ErrInvalidKey)
	}
	return &RSAPublicKey{
		modulus:        new(big.Int).Set(n),
		publicExponent: new(big.Int).Set(e),
	}, nil
}

// RSAPublicKeyFromDER decodes a PKCS#1 RSAPublicKey from DER.
func RSAPublicKeyFromDER(der []byte) (*RSAPublicKey, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	seq, err := u.AsSequence()
	if err != nil || seq.Len() != 2 {
		return nil, fmt.Errorf("%w: RSAPublicKey must be a 2-element SEQUENCE", ErrInvalidKey)
	}
	el0, _ := seq.At(0)
	nInt, err := el0.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid RSA modulus: %v", ErrInvalidKey, err)
	}
	el1, _ := seq.At(1)
	eInt, err := el1.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid RSA public exponent: %v", ErrInvalidKey, err)
	}
	return NewRSAPublicKey(nInt.BigInt(), eInt.BigInt())
}

// Modulus returns a copy of the RSA modulus n.
func (k *RSAPublicKey) Modulus() *big.Int { return new(big.Int).Set(k.modulus) }

// PublicExponent returns a copy of the RSA public exponent e.
func (k *RSAPublicKey) PublicExponent() *big.Int { return new(big.Int).Set(k.publicExponent) }

// BitLen returns the modulus bit length.
func (k *RSAPublicKey) BitLen() int { return k.modulus.BitLen() }

// ToASN1 encodes k as a PKCS#1 SEQUENCE.
func (k *RSAPublicKey) ToASN1() *asn1.Sequence {
	return asn1.NewSequence(asn1.NewIntegerBig(k.modulus), asn1.NewIntegerBig(k.publicExponent))
}

// ToDER encodes k as PKCS#1 DER bytes.
func (k *RSAPublicKey) ToDER() ([]byte, error) { return k.ToASN1().ToDER() }

// ToPEM encodes k as an RSA PUBLIC KEY PEM block.
func (k *RSAPublicKey) ToPEM() (*pem.PEM, error) {
	der, err := k.ToDER()
	if err != nil {
		return nil, err
	}
	return pem.New(pem.TypeRSAPublicKey, der), nil
}

// PublicKeyInfo wraps k into a SubjectPublicKeyInfo.
func (k *RSAPublicKey) PublicKeyInfo() (*PublicKeyInfo, error) {
	der, err := k.ToDER()
	if err != nil {
		return nil, err
	}
	return NewPublicKeyInfo(RSAEncryption(), asn1.NewBitString(der, 0))
}

// Stdlib returns *rsa.PublicKey.
func (k *RSAPublicKey) Stdlib() (*rsa.PublicKey, error) {
	if k.BitLen() > 8192 || k.publicExponent.BitLen() > 31 || k.publicExponent.Bit(0) == 0 || k.publicExponent.Cmp(big.NewInt(3)) < 0 {
		return nil, fmt.Errorf("%w: unsupported RSA key size or exponent", ErrInvalidKey)
	}
	return &rsa.PublicKey{
		N: k.Modulus(),
		E: int(k.publicExponent.Int64()),
	}, nil
}

// ECPublicKey represents an elliptic curve public key point and optional named curve OID.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\Asymmetric\EC\ECPublicKey.
type ECPublicKey struct {
	point      []byte
	namedCurve string
}

// NewECPublicKey validates and constructs an ECPublicKey.
func NewECPublicKey(point []byte, namedCurve string) (*ECPublicKey, error) {
	if len(point) < 1 {
		return nil, fmt.Errorf("%w: empty EC point", ErrInvalidKey)
	}
	switch point[0] {
	case 0x04:
		if len(point) < 3 || (len(point)-1)%2 != 0 {
			return nil, fmt.Errorf("%w: invalid uncompressed EC point length %d", ErrInvalidKey, len(point))
		}
	case 0x02, 0x03:
		if len(point) < 2 {
			return nil, fmt.Errorf("%w: invalid compressed EC point length %d", ErrInvalidKey, len(point))
		}
	default:
		return nil, fmt.Errorf("%w: unsupported EC point prefix 0x%02x", ErrInvalidKey, point[0])
	}
	return &ECPublicKey{point: bytes.Clone(point), namedCurve: namedCurve}, nil
}

// Point returns a copy of the encoded EC point octets.
func (k *ECPublicKey) Point() []byte { return bytes.Clone(k.point) }

// NamedCurve returns the named curve OID.
func (k *ECPublicKey) NamedCurve() string { return k.namedCurve }

// IsCompressed reports whether the point uses SEC1 compressed encoding.
func (k *ECPublicKey) IsCompressed() bool {
	return len(k.point) > 0 && (k.point[0] == 0x02 || k.point[0] == 0x03)
}

// Coordinates returns (x, y) for an uncompressed EC point.
func (k *ECPublicKey) Coordinates() (x, y *big.Int, err error) {
	if k.IsCompressed() || len(k.point) < 3 || k.point[0] != 0x04 {
		return nil, nil, fmt.Errorf("%w: EC point is not uncompressed", ErrInvalidKey)
	}
	coordLen := (len(k.point) - 1) / 2
	x = new(big.Int).SetBytes(k.point[1 : 1+coordLen])
	y = new(big.Int).SetBytes(k.point[1+coordLen:])
	return x, y, nil
}

// PublicKeyInfo wraps k into a SubjectPublicKeyInfo.
func (k *ECPublicKey) PublicKeyInfo() (*PublicKeyInfo, error) {
	algo, err := ECPublicKeyAlg(k.namedCurve)
	if err != nil {
		return nil, err
	}
	return NewPublicKeyInfo(algo, asn1.NewBitString(k.point, 0))
}

// PrivateKeyInfo represents a PKCS#8 PrivateKeyInfo / RFC 5958 OneAsymmetricKey.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo and OneAsymmetricKey.
type PrivateKeyInfo struct {
	version   int
	algo      *AlgorithmIdentifier
	keyData   []byte
	attrs     *asn1.Set
	publicKey *asn1.BitString
}

// PKCS#8 / RFC 5958 version constants.
const (
	PrivateKeyVersion1 = 0
	PrivateKeyVersion2 = 1
)

// NewPrivateKeyInfo constructs a PKCS#8 v1 PrivateKeyInfo.
func NewPrivateKeyInfo(algo *AlgorithmIdentifier, keyData []byte) (*PrivateKeyInfo, error) {
	if algo == nil {
		return nil, fmt.Errorf("%w: algorithm identifier required", ErrInvalidKey)
	}
	return &PrivateKeyInfo{
		version: PrivateKeyVersion1,
		algo:    algo,
		keyData: bytes.Clone(keyData),
	}, nil
}

// PrivateKeyInfoFromASN1 decodes PrivateKeyInfo / OneAsymmetricKey from an ASN.1 SEQUENCE.
func PrivateKeyInfoFromASN1(seq *asn1.Sequence) (*PrivateKeyInfo, error) {
	if seq == nil || seq.Len() < 3 {
		return nil, fmt.Errorf("%w: PrivateKeyInfo must have at least 3 elements", ErrInvalidKey)
	}
	if err := seq.AssertTaggedFields("OneAsymmetricKey", 3, 0, 1); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	el0, _ := seq.At(0)
	verInt, err := el0.AsInteger()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid version: %v", ErrInvalidKey, err)
	}
	ver, err := verInt.Int()
	if err != nil || (ver != PrivateKeyVersion1 && ver != PrivateKeyVersion2) {
		return nil, fmt.Errorf("%w: unsupported PrivateKeyInfo version %d", ErrInvalidKey, ver)
	}
	el1, _ := seq.At(1)
	algoSeq, err := el1.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	algo, err := AlgorithmIdentifierFromASN1(algoSeq)
	if err != nil {
		return nil, err
	}
	el2, _ := seq.At(2)
	keyOctets, err := el2.AsOctetString()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	pki := &PrivateKeyInfo{
		version: ver,
		algo:    algo,
		keyData: keyOctets.Bytes(),
	}
	if seq.HasTagged(0) {
		t0, _ := seq.GetTagged(0)
		imp, err := t0.Implicit(asn1.TagSet)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid attributes: %v", ErrInvalidKey, err)
		}
		attrs, err := imp.AsSet()
		if err != nil {
			return nil, fmt.Errorf("%w: invalid attributes: %v", ErrInvalidKey, err)
		}
		pki.attrs = attrs
	}
	if seq.HasTagged(1) {
		if ver < PrivateKeyVersion2 {
			return nil, fmt.Errorf("%w: publicKey field requires OneAsymmetricKey version 2", ErrInvalidKey)
		}
		t1, _ := seq.GetTagged(1)
		imp, err := t1.Implicit(asn1.TagBitString)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid publicKey: %v", ErrInvalidKey, err)
		}
		bs, err := imp.AsBitString()
		if err != nil {
			return nil, fmt.Errorf("%w: invalid publicKey: %v", ErrInvalidKey, err)
		}
		pki.publicKey = bs
	}
	return pki, nil
}

// PrivateKeyInfoFromDER decodes PrivateKeyInfo from DER bytes.
func PrivateKeyInfoFromDER(der []byte) (*PrivateKeyInfo, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	seq, err := u.AsSequence()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return PrivateKeyInfoFromASN1(seq)
}

// PrivateKeyInfoFromPEM decodes PrivateKeyInfo from PRIVATE KEY, RSA PRIVATE KEY,
// or EC PRIVATE KEY PEM blocks.
//
// PHP equivalent: PrivateKeyInfo::fromPEM().
func PrivateKeyInfoFromPEM(p *pem.PEM) (*PrivateKeyInfo, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil PEM", ErrInvalidKey)
	}
	switch p.Type() {
	case pem.TypePrivateKey:
		return PrivateKeyInfoFromDER(p.Data())
	case pem.TypeRSAPrivateKey:
		if _, err := stdx509.ParsePKCS1PrivateKey(p.Data()); err != nil {
			return nil, fmt.Errorf("%w: invalid PKCS#1 RSA private key: %v", ErrInvalidKey, err)
		}
		return NewPrivateKeyInfo(RSAEncryption(), p.Data())
	case pem.TypeECPrivateKey:
		curve, err := extractECPrivateKeyCurve(p.Data())
		if err != nil {
			return nil, err
		}
		algo, err := ECPublicKeyAlg(curve)
		if err != nil {
			return nil, err
		}
		return NewPrivateKeyInfo(algo, p.Data())
	default:
		return nil, fmt.Errorf("%w: unsupported PEM type %q", ErrInvalidKey, p.Type())
	}
}

// PrivateKeyInfoFromStdlib converts a Go standard library private key
// (*rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey) into a PrivateKeyInfo.
func PrivateKeyInfoFromStdlib(priv crypto.PrivateKey) (*PrivateKeyInfo, error) {
	der, err := stdx509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return PrivateKeyInfoFromDER(der)
}

func extractECPrivateKeyCurve(der []byte) (string, error) {
	u, err := asn1.FromDERExact(der)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	seq, err := u.AsSequence()
	if err != nil || seq.Len() < 2 {
		return "", fmt.Errorf("%w: invalid ECPrivateKey", ErrInvalidKey)
	}
	if !seq.HasTagged(0) {
		return "", fmt.Errorf("%w: ECPrivateKey missing namedCurve [0]", ErrInvalidKey)
	}
	t0, _ := seq.GetTagged(0)
	exp, err := t0.Explicit()
	if err != nil {
		return "", fmt.Errorf("%w: invalid ECPrivateKey namedCurve: %v", ErrInvalidKey, err)
	}
	oid, err := exp.AsObjectIdentifier()
	if err != nil {
		return "", fmt.Errorf("%w: invalid ECPrivateKey namedCurve OID: %v", ErrInvalidKey, err)
	}
	return oid.OID(), nil
}

// Version returns the PKCS#8 / RFC 5958 version (0 or 1).
func (p *PrivateKeyInfo) Version() int { return p.version }

// AlgorithmIdentifier returns the private key's algorithm identifier.
func (p *PrivateKeyInfo) AlgorithmIdentifier() *AlgorithmIdentifier { return p.algo }

// PrivateKeyData returns a copy of the inner privateKey octet string.
func (p *PrivateKeyInfo) PrivateKeyData() []byte { return bytes.Clone(p.keyData) }

// ToASN1 encodes p as an ASN.1 SEQUENCE.
func (p *PrivateKeyInfo) ToASN1() (*asn1.Sequence, error) {
	algoSeq, err := p.algo.ToASN1()
	if err != nil {
		return nil, err
	}
	elems := []asn1.Element{
		asn1.NewInteger(int64(p.version)),
		algoSeq,
		asn1.NewOctetString(p.keyData),
	}
	if p.attrs != nil {
		elems = append(elems, asn1.NewImplicitlyTagged(0, p.attrs))
	}
	if p.publicKey != nil {
		elems = append(elems, asn1.NewImplicitlyTagged(1, p.publicKey))
	}
	return asn1.NewSequence(elems...), nil
}

// ToDER encodes p as DER bytes.
func (p *PrivateKeyInfo) ToDER() ([]byte, error) {
	seq, err := p.ToASN1()
	if err != nil {
		return nil, err
	}
	return seq.ToDER()
}

// ToPEM encodes p as a PRIVATE KEY PEM block.
func (p *PrivateKeyInfo) ToPEM() (*pem.PEM, error) {
	der, err := p.ToDER()
	if err != nil {
		return nil, err
	}
	return pem.New(pem.TypePrivateKey, der), nil
}

// StdlibPrivateKey parses p into a Go standard library private key.
func (p *PrivateKeyInfo) StdlibPrivateKey() (crypto.PrivateKey, error) {
	der, err := p.ToDER()
	if err != nil {
		return nil, err
	}
	priv, err := stdx509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return priv, nil
}

// Ed448PrivateKeySeed extracts the 57-byte RFC 8410 Ed448 private key seed
// from the inner DER OCTET STRING inside PKCS#8 privateKey.
func (p *PrivateKeyInfo) Ed448PrivateKeySeed() ([]byte, error) {
	if p.algo.OID() != OIDEd448 {
		return nil, fmt.Errorf("%w: expected Ed448, got %s", ErrInvalidKey, p.algo.Name())
	}
	return unwrapRFC8410PrivateKey(p.keyData, ed448.SeedSize)
}

// Ed25519PrivateKeySeed extracts the 32-byte RFC 8410 Ed25519 private key seed.
func (p *PrivateKeyInfo) Ed25519PrivateKeySeed() ([]byte, error) {
	if p.algo.OID() != OIDEd25519 {
		return nil, fmt.Errorf("%w: expected Ed25519, got %s", ErrInvalidKey, p.algo.Name())
	}
	return unwrapRFC8410PrivateKey(p.keyData, ed25519.SeedSize)
}

func unwrapRFC8410PrivateKey(raw []byte, wantLen int) ([]byte, error) {
	u, err := asn1.FromDERExact(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid RFC 8410 CurvePrivateKey: %v", ErrInvalidKey, err)
	}
	os, err := u.AsOctetString()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid RFC 8410 CurvePrivateKey: %v", ErrInvalidKey, err)
	}
	if len(os.Bytes()) != wantLen {
		return nil, fmt.Errorf("%w: RFC 8410 private key length %d, want %d", ErrInvalidKey, len(os.Bytes()), wantLen)
	}
	return os.Bytes(), nil
}

// PublicKeyInfo derives the matching SubjectPublicKeyInfo for p.
func (p *PrivateKeyInfo) PublicKeyInfo() (*PublicKeyInfo, error) {
	if _, ok := mlParams(p.algo.oid); ok {
		return p.mlPublic()
	}
	if p.publicKey != nil {
		return NewPublicKeyInfo(p.algo, p.publicKey)
	}
	switch p.algo.OID() {
	case OIDRSASSAPSSEncryption:
		priv, err := stdx509.ParsePKCS1PrivateKey(p.keyData)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return NewPublicKeyInfo(p.algo, asn1.NewBitString(stdx509.MarshalPKCS1PublicKey(&priv.PublicKey), 0))
	case OIDX25519:
		seed, err := unwrapRFC8410PrivateKey(p.keyData, 32)
		if err != nil {
			return nil, err
		}
		priv, err := ecdh.X25519().NewPrivateKey(seed)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return NewPublicKeyInfo(p.algo, asn1.NewBitString(priv.PublicKey().Bytes(), 0))
	case OIDX448:
		seed, err := unwrapRFC8410PrivateKey(p.keyData, 56)
		if err != nil {
			return nil, err
		}
		var pub x448.Key
		x448.KeyGen(&pub, (*x448.Key)(seed))
		return NewPublicKeyInfo(p.algo, asn1.NewBitString(pub[:], 0))
	}
	if p.algo.OID() == OIDEd448 {
		seed, err := p.Ed448PrivateKeySeed()
		if err != nil {
			return nil, err
		}
		pub := ed448.NewKeyFromSeed(seed).Public().(ed448.PublicKey)
		return NewPublicKeyInfo(Ed448Alg(), asn1.NewBitString(pub, 0))
	}
	priv, err := p.StdlibPrivateKey()
	if err != nil {
		return nil, err
	}
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return PublicKeyInfoFromStdlib(&k.PublicKey)
	case *ecdsa.PrivateKey:
		return PublicKeyInfoFromStdlib(&k.PublicKey)
	case ed25519.PrivateKey:
		return PublicKeyInfoFromStdlib(k.Public())
	default:
		return nil, fmt.Errorf("%w: cannot derive public key for %T", ErrUnsupportedAlgorithm, priv)
	}
}

// CurveForOID returns the Go stdlib elliptic.Curve for supported NIST curves.
func CurveForOID(oid string) (elliptic.Curve, bool) {
	switch oid {
	case CurveSecp224r1:
		return elliptic.P224(), true
	case CurvePrime256v1:
		return elliptic.P256(), true
	case CurveSecp384r1:
		return elliptic.P384(), true
	case CurveSecp521r1:
		return elliptic.P521(), true
	default:
		return nil, false
	}
}

// String omits private material. Use ToDER for explicit export.
func (PrivateKeyInfo) String() string { return "[redacted private key]" }

// GoString omits private material from Go syntax formatting.
func (p PrivateKeyInfo) GoString() string { return p.String() }
