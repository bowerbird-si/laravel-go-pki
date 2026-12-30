package cryptotypes

import (
	"crypto/mldsa"
	"fmt"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
)

// RFC 9881 MLDSAAlgorithmIdentifier OIDs.
const (
	OIDMLDSA44 = "2.16.840.1.101.3.4.3.17"
	OIDMLDSA65 = "2.16.840.1.101.3.4.3.18"
	OIDMLDSA87 = "2.16.840.1.101.3.4.3.19"
)

func mlParams(oid string) (mldsa.Parameters, bool) {
	switch oid {
	case OIDMLDSA44:
		return mldsa.MLDSA44(), true
	case OIDMLDSA65:
		return mldsa.MLDSA65(), true
	case OIDMLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// NewMLDSAPrivateKey constructs a seed-form MLDSAPrivateKey (RFC 9881).
func NewMLDSAPrivateKey(oid string, seed []byte) (*PrivateKeyInfo, error) {
	if _, ok := mlParams(oid); !ok || len(seed) != 32 {
		return nil, ErrInvalidKey
	}
	return NewPrivateKeyInfo(&AlgorithmIdentifier{oid: oid}, append([]byte{0x80, 32}, seed...))
}

func (p *PrivateKeyInfo) mlKey() (*mldsa.PrivateKey, error) {
	params, ok := mlParams(p.algo.oid)
	if !ok || len(p.keyData) != 34 || p.keyData[0] != 0x80 || p.keyData[1] != 32 {
		return nil, fmt.Errorf("%w: ML-DSA requires a 32-byte RFC 9881 seed key", ErrInvalidKey)
	}
	return mldsa.NewPrivateKey(params, p.keyData[2:])
}

func (p *PrivateKeyInfo) mlPublic() (*PublicKeyInfo, error) {
	k, err := p.mlKey()
	if err != nil {
		return nil, err
	}
	return NewPublicKeyInfo(p.algo, asn1.NewBitString(k.PublicKey().Bytes(), 0))
}

func verifyML(data []byte, sig *Signature, p *PublicKeyInfo) (bool, error) {
	params, ok := mlParams(p.algo.oid)
	if !ok {
		return false, ErrInvalidKey
	}
	pub, err := mldsa.NewPublicKey(params, p.bits.Bytes())
	if err != nil {
		return false, ErrInvalidKey
	}
	return mldsa.Verify(pub, data, sig.Bytes(), nil) == nil, nil
}
