package cryptotypes

import (
	"bytes"
	"crypto"
	"crypto/rsa"

	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

// PSSParameters records the supported RSASSAPSSAlgorithmIdentifier settings.
// MGF1 must use the message hash and the trailer field must be 1.
type PSSParameters struct {
	Hash       crypto.Hash
	SaltLength int
}

func pssHash(id pkix.AlgorithmIdentifier) crypto.Hash {
	if len(id.Parameters.FullBytes) != 0 && !bytes.Equal(id.Parameters.FullBytes, asn1.NullBytes) {
		return 0
	}
	return map[string]crypto.Hash{OIDSHA1: crypto.SHA1, OIDSHA224: crypto.SHA224, OIDSHA256: crypto.SHA256, OIDSHA384: crypto.SHA384, OIDSHA512: crypto.SHA512}[id.Algorithm.String()]
}

func exactASN(data []byte, v any) bool {
	rest, err := asn1.Unmarshal(data, v)
	if err != nil || len(rest) != 0 {
		return false
	}
	return true
}

// PSSParameters decodes a parameter sequence. Missing parameters are only valid on unrestricted keys.
func (a *AlgorithmIdentifier) PSSParameters() (PSSParameters, error) {
	var p PSSParameters
	if a == nil || a.oid != OIDRSASSAPSSEncryption || a.params == nil {
		return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
	}
	der, err := a.params.ToDER()
	if err != nil {
		return p, err
	}
	var raw asn1.RawValue
	if !exactASN(der, &raw) || raw.Class != 0 || raw.Tag != 16 || !raw.IsCompound {
		return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
	}
	p.Hash = crypto.SHA1
	p.SaltLength = 20
	mgf := crypto.SHA1
	next := 0
	for data := raw.Bytes; len(data) > 0; {
		var v asn1.RawValue
		data, err = asn1.Unmarshal(data, &v)
		if err != nil || v.Class != 2 || !v.IsCompound || v.Tag < next || v.Tag > 3 {
			return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
		}
		next = v.Tag + 1
		switch v.Tag {
		case 0, 1:
			var id pkix.AlgorithmIdentifier
			if !exactASN(v.Bytes, &id) {
				return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
			}
			canonical, e := asn1.Marshal(id)
			if e != nil || !bytes.Equal(canonical, v.Bytes) {
				return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
			}
			if v.Tag == 0 {
				p.Hash = pssHash(id)
			} else {
				var inner pkix.AlgorithmIdentifier
				if id.Algorithm.String() != "1.2.840.113549.1.1.8" || !exactASN(id.Parameters.FullBytes, &inner) {
					return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
				}
				canon, e := asn1.Marshal(inner)
				if e != nil || !bytes.Equal(canon, id.Parameters.FullBytes) {
					return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
				}
				mgf = pssHash(inner)
			}
		case 2:
			if !exactASN(v.Bytes, &p.SaltLength) || p.SaltLength < 1 || p.SaltLength > 16384 {
				return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
			}
		case 3:
			var t int
			if !exactASN(v.Bytes, &t) || t != 1 {
				return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
			}
		}
	}
	if !p.Hash.Available() || mgf != p.Hash {
		return p, fmt.Errorf("%w: invalid or unsupported RSASSA-PSS parameters", ErrInvalidAlgorithm)
	}
	return p, nil
}

func verifyPSS(data []byte, sig *Signature, key *PublicKeyInfo, algo *AlgorithmIdentifier) (bool, error) {
	p, err := algo.PSSParameters()
	if err != nil {
		return false, err
	}
	if key.algo.oid == OIDRSASSAPSSEncryption && key.algo.params != nil {
		r, err := key.algo.PSSParameters()
		if err != nil {
			return false, err
		}
		if r.Hash != p.Hash || p.SaltLength < r.SaltLength {
			return false, nil
		}
	}
	rk, err := key.RSAPublicKey()
	if err != nil {
		return false, err
	}
	pk, err := rk.Stdlib()
	if err != nil {
		return false, ErrInvalidKey
	}
	h := p.Hash.New()
	h.Write(data)
	return rsa.VerifyPSS(pk, p.Hash, h.Sum(nil), sig.Bytes(), &rsa.PSSOptions{SaltLength: p.SaltLength, Hash: p.Hash}) == nil, nil
}
