// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package cryptotypes

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"

	"github.com/cloudflare/circl/sign/ed448"
)

// Crypto defines the cryptographic signing, verification, and symmetric cipher
// operations used across X.509 certificates, CSRs, and attribute certificates.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoBridge\Crypto.
type Crypto interface {
	Sign(data []byte, privKey *PrivateKeyInfo, algo *AlgorithmIdentifier) (*Signature, error)
	Verify(data []byte, sig *Signature, pubKey *PublicKeyInfo, algo *AlgorithmIdentifier) (bool, error)
	Encrypt(data, key []byte, algo *AlgorithmIdentifier) ([]byte, error)
	Decrypt(data, key []byte, algo *AlgorithmIdentifier) ([]byte, error)
	SupportsSignatureAlgorithm(algo *AlgorithmIdentifier) bool
}

// StdlibCrypto implements [Crypto] using Go's standard library crypto packages.
//
// PHP equivalent: SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto.
type StdlibCrypto struct{}

// DefaultCrypto returns the default standard library [Crypto] engine.
//
// PHP equivalent: Crypto::getDefault().
func DefaultCrypto() Crypto {
	return &StdlibCrypto{}
}

// SupportsSignatureAlgorithm reports whether StdlibCrypto can verify signatures
// made with algo.
//
// PHP equivalent: OpenSSLCrypto::supportsSignatureAlgorithm().
func (c *StdlibCrypto) SupportsSignatureAlgorithm(algo *AlgorithmIdentifier) bool {
	if algo == nil {
		return false
	}
	switch algo.OID() {
	case OIDRSASSAPSSEncryption:
		_, err := algo.PSSParameters()
		return err == nil
	case OIDMD5WithRSAEncryption, OIDSHA1WithRSAEncryption,
		OIDSHA224WithRSAEncryption, OIDSHA256WithRSAEncryption,
		OIDSHA384WithRSAEncryption, OIDSHA512WithRSAEncryption,
		OIDECDSAWithSHA1, OIDECDSAWithSHA224, OIDECDSAWithSHA256,
		OIDECDSAWithSHA384, OIDECDSAWithSHA512,
		OIDEd25519, OIDEd448, OIDMLDSA44, OIDMLDSA65, OIDMLDSA87:
		return true
	default:
		return false
	}
}

// Sign signs data with privKey using algo.
//
// PHP equivalent: OpenSSLCrypto::sign().
func (c *StdlibCrypto) Sign(data []byte, privKey *PrivateKeyInfo, algo *AlgorithmIdentifier) (*Signature, error) {
	if privKey == nil || algo == nil {
		return nil, fmt.Errorf("%w: private key and algorithm are required", ErrCrypto)
	}
	if !algo.SupportsKeyAlgorithm(privKey.AlgorithmIdentifier()) {
		return nil, fmt.Errorf("%w: %s with %s", ErrAlgorithmKeyMismatch, algo.Name(), privKey.AlgorithmIdentifier().Name())
	}
	if _, ok := mlParams(algo.OID()); ok {
		k, err := privKey.mlKey()
		if err != nil {
			return nil, err
		}
		raw, err := k.Sign(nil, data, nil)
		if err != nil {
			return nil, err
		}
		return SignatureFromData(raw, algo)
	}
	if algo.OID() == OIDEd448 {
		seed, err := privKey.Ed448PrivateKeySeed()
		if err != nil {
			return nil, err
		}
		raw := ed448.Sign(ed448.NewKeyFromSeed(seed), data, "")
		return SignatureFromData(raw, algo)
	}
	priv, err := privKey.StdlibPrivateKey()
	if err != nil {
		return nil, err
	}
	switch algo.OID() {
	case OIDEd25519:
		ek, ok := priv.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: expected Ed25519 private key", ErrInvalidKey)
		}
		raw := ed25519.Sign(ek, data)
		return SignatureFromData(raw, algo)
	case OIDMD5WithRSAEncryption, OIDSHA1WithRSAEncryption,
		OIDSHA224WithRSAEncryption, OIDSHA256WithRSAEncryption,
		OIDSHA384WithRSAEncryption, OIDSHA512WithRSAEncryption:
		rk, ok := priv.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: expected RSA private key", ErrInvalidKey)
		}
		h, digest, err := hashForSignatureOID(algo.OID(), data)
		if err != nil {
			return nil, err
		}
		raw, err := rsa.SignPKCS1v15(rand.Reader, rk, h, digest)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCrypto, err)
		}
		return SignatureFromData(raw, algo)
	case OIDECDSAWithSHA1, OIDECDSAWithSHA224, OIDECDSAWithSHA256,
		OIDECDSAWithSHA384, OIDECDSAWithSHA512:
		ecKey, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: expected ECDSA private key", ErrInvalidKey)
		}
		_, digest, err := hashForSignatureOID(algo.OID(), data)
		if err != nil {
			return nil, err
		}
		raw, err := ecdsa.SignASN1(rand.Reader, ecKey, digest)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCrypto, err)
		}
		return SignatureFromData(raw, algo)
	default:
		return nil, fmt.Errorf("%w: %s signing is not supported", ErrUnsupportedAlgorithm, algo.Name())
	}
}

// Verify verifies sig over data using pubKey and algo.
//
// PHP equivalent: OpenSSLCrypto::verify().
func (c *StdlibCrypto) Verify(data []byte, sig *Signature, pubKey *PublicKeyInfo, algo *AlgorithmIdentifier) (bool, error) {
	if sig == nil || pubKey == nil || algo == nil {
		return false, fmt.Errorf("%w: signature, public key, and algorithm are required", ErrCrypto)
	}
	if !algo.SupportsKeyAlgorithm(pubKey.AlgorithmIdentifier()) {
		return false, fmt.Errorf("%w: %s with %s", ErrAlgorithmKeyMismatch, algo.Name(), pubKey.AlgorithmIdentifier().Name())
	}
	if _, ok := mlParams(algo.OID()); ok {
		return verifyML(data, sig, pubKey)
	}
	switch algo.OID() {
	case OIDRSASSAPSSEncryption:
		return verifyPSS(data, sig, pubKey, algo)
	case OIDEd25519:
		ek, err := pubKey.Ed25519PublicKey()
		if err != nil {
			return false, nil
		}
		raw := sig.Bytes()
		if len(raw) != ed25519.SignatureSize {
			return false, nil
		}
		return ed25519.Verify(ek, data, raw), nil
	case OIDEd448:
		ek, err := pubKey.Ed448PublicKey()
		if err != nil {
			return false, nil
		}
		raw := sig.Bytes()
		if len(raw) != ed448.SignatureSize {
			return false, nil
		}
		return ed448.Verify(ed448.PublicKey(ek), data, raw, ""), nil
	case OIDMD5WithRSAEncryption, OIDSHA1WithRSAEncryption,
		OIDSHA224WithRSAEncryption, OIDSHA256WithRSAEncryption,
		OIDSHA384WithRSAEncryption, OIDSHA512WithRSAEncryption:
		rk, err := pubKey.RSAPublicKey()
		if err != nil {
			return false, err
		}
		stdKey, err := rk.Stdlib()
		if err != nil {
			return false, err
		}
		h, digest, err := hashForSignatureOID(algo.OID(), data)
		if err != nil {
			return false, err
		}
		err = rsa.VerifyPKCS1v15(stdKey, h, digest, sig.Bytes())
		return err == nil, nil
	case OIDECDSAWithSHA1, OIDECDSAWithSHA224, OIDECDSAWithSHA256,
		OIDECDSAWithSHA384, OIDECDSAWithSHA512:
		pub, err := pubKey.StdlibPublicKey()
		if err != nil {
			return false, err
		}
		ecKey, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false, fmt.Errorf("%w: expected ECDSA public key", ErrInvalidKey)
		}
		_, digest, err := hashForSignatureOID(algo.OID(), data)
		if err != nil {
			return false, err
		}
		return ecdsa.VerifyASN1(ecKey, digest, sig.Bytes()), nil
	default:
		return false, fmt.Errorf("%w: %s verification is not supported", ErrUnsupportedAlgorithm, algo.Name())
	}
}

// Encrypt encrypts data with key using the block cipher described by algo in
// raw CBC mode (no automatic padding, matching PHP OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING).
//
// PHP equivalent: OpenSSLCrypto::encrypt().
func (c *StdlibCrypto) Encrypt(data, key []byte, algo *AlgorithmIdentifier) ([]byte, error) {
	block, iv, err := cipherBlockAndIV(key, algo)
	if err != nil {
		return nil, err
	}
	if len(data)%block.BlockSize() != 0 {
		return nil, fmt.Errorf("%w: plaintext length %d is not a multiple of block size %d", ErrCrypto, len(data), block.BlockSize())
	}
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

// Decrypt decrypts data with key using the block cipher described by algo in
// raw CBC mode (no automatic unpadding).
//
// PHP equivalent: OpenSSLCrypto::decrypt().
func (c *StdlibCrypto) Decrypt(data, key []byte, algo *AlgorithmIdentifier) ([]byte, error) {
	block, iv, err := cipherBlockAndIV(key, algo)
	if err != nil {
		return nil, err
	}
	if len(data)%block.BlockSize() != 0 {
		return nil, fmt.Errorf("%w: ciphertext length %d is not a multiple of block size %d", ErrCrypto, len(data), block.BlockSize())
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

func cipherBlockAndIV(key []byte, algo *AlgorithmIdentifier) (cipher.Block, []byte, error) {
	if algo == nil {
		return nil, nil, ErrInvalidAlgorithm
	}
	wantKey, err := algo.KeySize()
	if err != nil {
		return nil, nil, err
	}
	if len(key) != wantKey {
		return nil, nil, fmt.Errorf("%w: key length for %s must be %d, got %d", ErrInvalidKey, algo.Name(), wantKey, len(key))
	}
	iv, err := algo.IV()
	if err != nil {
		return nil, nil, err
	}
	switch algo.OID() {
	case OIDAES128CBC, OIDAES192CBC, OIDAES256CBC:
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrCrypto, err)
		}
		return b, iv, nil
	case OIDDESCBC:
		b, err := des.NewCipher(key)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrCrypto, err)
		}
		return b, iv, nil
	case OIDDESEDE3CBC:
		b, err := des.NewTripleDESCipher(key)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrCrypto, err)
		}
		return b, iv, nil
	default:
		return nil, nil, fmt.Errorf("%w: cipher %s is not supported", ErrUnsupportedAlgorithm, algo.Name())
	}
}

func hashForSignatureOID(oid string, data []byte) (crypto.Hash, []byte, error) {
	switch oid {
	case OIDMD5WithRSAEncryption:
		sum := md5.Sum(data)
		return crypto.MD5, sum[:], nil
	case OIDSHA1WithRSAEncryption, OIDECDSAWithSHA1:
		sum := sha1.Sum(data)
		return crypto.SHA1, sum[:], nil
	case OIDSHA224WithRSAEncryption, OIDECDSAWithSHA224:
		sum := sha256.Sum224(data)
		return crypto.SHA224, sum[:], nil
	case OIDSHA256WithRSAEncryption, OIDECDSAWithSHA256:
		sum := sha256.Sum256(data)
		return crypto.SHA256, sum[:], nil
	case OIDSHA384WithRSAEncryption, OIDECDSAWithSHA384:
		sum := sha512.Sum384(data)
		return crypto.SHA384, sum[:], nil
	case OIDSHA512WithRSAEncryption, OIDECDSAWithSHA512:
		sum := sha512.Sum512(data)
		return crypto.SHA512, sum[:], nil
	default:
		return 0, nil, fmt.Errorf("%w: unsupported digest for OID %s", ErrUnsupportedAlgorithm, oid)
	}
}
