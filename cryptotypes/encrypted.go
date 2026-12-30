package cryptotypes

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	stdpem "encoding/pem"
	"errors"
	"hash"
	"strings"

	der "github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/pem"
)

// ErrInvalidPassword covers damaged encrypted PKCS#8 data and incorrect passwords.
var ErrInvalidPassword = errors.New("pki: cannot decrypt private key")

var (
	pbes2OID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	pbkdfOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
)

type derivation struct {
	Salt       []byte
	Iterations int
	Length     int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}
type encryptionParams struct {
	KDF struct {
		Algorithm asn1.ObjectIdentifier
		Params    derivation
	}
	Cipher struct {
		Algorithm asn1.ObjectIdentifier
		IV        []byte
	}
}
type envelope struct {
	Algorithm struct {
		OID    asn1.ObjectIdentifier
		Params encryptionParams
	}
	Data []byte
}

// EncryptedPrivateKeyInfo represents PHP's PBES2 encrypted PKCS#8 envelope.
type EncryptedPrivateKeyInfo struct{ wire envelope }

func (EncryptedPrivateKeyInfo) String() string     { return "[encrypted private key]" }
func (e EncryptedPrivateKeyInfo) GoString() string { return e.String() }

func (w *envelope) parameters() (func() hash.Hash, int, error) {
	p := w.Algorithm.Params
	d := p.KDF.Params
	blockSize := aes.BlockSize
	if p.Cipher.Algorithm.String() == "1.2.840.113549.3.7" {
		blockSize = des.BlockSize
	}
	if !w.Algorithm.OID.Equal(pbes2OID) || !p.KDF.Algorithm.Equal(pbkdfOID) || d.Iterations < 1 || d.Iterations > 1000000 || len(d.Salt) < 1 || len(d.Salt) > 1024 || len(p.Cipher.IV) != blockSize || len(w.Data) == 0 || len(w.Data)%blockSize != 0 {
		return nil, 0, ErrInvalidPassword
	}
	size := map[string]int{"1.2.840.113549.3.7": 24, "2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32}[p.Cipher.Algorithm.String()]
	if size == 0 || d.Length != 0 && d.Length != size {
		return nil, 0, ErrInvalidPassword
	}
	if params := d.PRF.Parameters.FullBytes; len(params) > 0 && !bytes.Equal(params, asn1.NullBytes) {
		return nil, 0, ErrInvalidPassword
	}
	hashes := map[string]func() hash.Hash{"": sha1.New, "1.2.840.113549.2.7": sha1.New, "1.2.840.113549.2.8": sha256.New224, "1.2.840.113549.2.9": sha256.New, "1.2.840.113549.2.10": sha512.New384, "1.2.840.113549.2.11": sha512.New}
	h := hashes[d.PRF.Algorithm.String()]
	if h == nil {
		return nil, 0, ErrInvalidPassword
	}
	return h, size, nil
}

func (w *envelope) block(password []byte) (cipher.Block, error) {
	h, size, err := w.parameters()
	if err != nil {
		return nil, err
	}
	d := w.Algorithm.Params.KDF.Params
	key, err := pbkdf2.Key(h, string(password), d.Salt, d.Iterations, size)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	defer clear(key)
	if w.Algorithm.Params.Cipher.Algorithm.String() == "1.2.840.113549.3.7" {
		return des.NewTripleDESCipher(key)
	}
	return aes.NewCipher(key)
}

// EncryptedPrivateKeyInfoFromDER reads PBES2 and validates the derivation budget before decryption.
func EncryptedPrivateKeyInfoFromDER(data []byte) (*EncryptedPrivateKeyInfo, error) {
	if _, err := der.FromDERExact(data); err != nil {
		return nil, ErrInvalidPassword
	}
	var w envelope
	if rest, err := asn1.Unmarshal(bytes.Clone(data), &w); err != nil || len(rest) != 0 {
		return nil, ErrInvalidPassword
	}
	if _, _, err := w.parameters(); err != nil {
		return nil, err
	}
	if canon, err := asn1.Marshal(w); err != nil || !bytes.Equal(canon, data) {
		return nil, ErrInvalidPassword
	}
	return &EncryptedPrivateKeyInfo{w}, nil
}

// EncryptPrivateKeyInfo uses PHP's default PBKDF2-HMAC-SHA256 and AES-256-CBC profile.
func EncryptPrivateKeyInfo(key *PrivateKeyInfo, password []byte) (*EncryptedPrivateKeyInfo, error) {
	if key == nil {
		return nil, ErrInvalidKey
	}
	raw, err := key.ToDER()
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var w envelope
	w.Algorithm.OID = pbes2OID
	p := &w.Algorithm.Params
	p.KDF.Algorithm = pbkdfOID
	p.KDF.Params = derivation{Salt: make([]byte, 16), Iterations: 100000, PRF: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}, Parameters: asn1.NullRawValue}}
	p.Cipher.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	p.Cipher.IV = make([]byte, 16)
	rand.Read(p.KDF.Params.Salt)
	rand.Read(p.Cipher.IV)
	n := 16 - len(raw)%16
	w.Data = append(bytes.Clone(raw), bytes.Repeat([]byte{byte(n)}, n)...)
	block, err := w.block(password)
	if err != nil {
		clear(w.Data)
		return nil, err
	}
	cipher.NewCBCEncrypter(block, p.Cipher.IV).CryptBlocks(w.Data, w.Data)
	return &EncryptedPrivateKeyInfo{w}, nil
}

// Decrypt returns the inner private key, or ErrInvalidPassword on failure.
func (e *EncryptedPrivateKeyInfo) Decrypt(password []byte) (*PrivateKeyInfo, error) {
	block, err := e.wire.block(password)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	b := bytes.Clone(e.wire.Data)
	defer clear(b)
	cipher.NewCBCDecrypter(block, e.wire.Algorithm.Params.Cipher.IV).CryptBlocks(b, b)
	n := int(b[len(b)-1])
	ok := subtle.ConstantTimeLessOrEq(1, n) & subtle.ConstantTimeLessOrEq(n, block.BlockSize())
	for i := 1; i <= block.BlockSize(); i++ {
		ok &= subtle.ConstantTimeLessOrEq(i, n) ^ 1 | subtle.ConstantTimeByteEq(b[len(b)-i], byte(n))
	}
	if ok != 1 {
		return nil, ErrInvalidPassword
	}
	key, err := PrivateKeyInfoFromDER(b[:len(b)-n])
	if err != nil {
		return nil, ErrInvalidPassword
	}
	return key, nil
}

// ToDER returns the encrypted PKCS#8 structure.
func (e *EncryptedPrivateKeyInfo) ToDER() ([]byte, error) { return asn1.Marshal(e.wire) }

// ToPEM returns an ENCRYPTED PRIVATE KEY block.
func (e *EncryptedPrivateKeyInfo) ToPEM() (*pem.PEM, error) {
	b, err := e.ToDER()
	if err != nil {
		return nil, err
	}
	return pem.New("ENCRYPTED PRIVATE KEY", b), nil
}

// PrivateKeyInfoFromEncryptedPEM reads a password-protected PKCS#8 PEM.
func PrivateKeyInfoFromEncryptedPEM(p *pem.PEM, password []byte) (*PrivateKeyInfo, error) {
	if p.IsEncrypted() {
		info, _ := p.Header("DEK-Info")
		if strings.HasPrefix(info, "DES-CBC,") {
			return nil, ErrInvalidPassword
		}
		// Traditional PEM is supported for importing existing keys only.
		//lint:ignore SA1019 Read-only compatibility with traditional OpenSSL PEM.
		raw, err := x509.DecryptPEMBlock(&stdpem.Block{Type: p.Type(), Headers: p.Headers(), Bytes: p.Data()}, password)
		if err != nil {
			return nil, ErrInvalidPassword
		}
		defer clear(raw)
		key, err := PrivateKeyInfoFromPEM(pem.New(p.Type(), raw))
		if err != nil {
			return nil, ErrInvalidPassword
		}
		return key, nil
	}
	if p.Type() != "ENCRYPTED PRIVATE KEY" {
		return nil, ErrInvalidPassword
	}
	e, err := EncryptedPrivateKeyInfoFromDER(p.Data())
	if err != nil {
		return nil, err
	}
	return e.Decrypt(password)
}
