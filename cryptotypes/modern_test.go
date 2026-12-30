package cryptotypes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/pem"
)

func TestMLDSASeedKeys(t *testing.T) {
	for _, oid := range []string{OIDMLDSA44, OIDMLDSA65, OIDMLDSA87} {
		// Synthetic test key only.
		k, err := NewMLDSAPrivateKey(oid, bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		pub, err := k.PublicKeyInfo()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := DefaultCrypto().Sign([]byte("test"), k, k.algo)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := DefaultCrypto().Verify([]byte("test"), sig, pub, k.algo); err != nil || !ok {
			t.Fatal("ML-DSA verification failed")
		}
		if ok, _ := DefaultCrypto().Verify([]byte("other"), sig, pub, k.algo); ok {
			t.Fatal("accepted different message")
		}
	}
}

func TestEncryptedKeyRoundTrip(t *testing.T) {
	k, err := NewMLDSAPrivateKey(OIDMLDSA44, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("synthetic-test-password")
	e, err := EncryptPrivateKeyInfo(k, pass)
	if err != nil {
		t.Fatal(err)
	}
	block, err := e.ToPEM()
	if err != nil {
		t.Fatal(err)
	}
	got, err := PrivateKeyInfoFromEncryptedPEM(block, pass)
	if err != nil || !bytes.Equal(got.keyData, k.keyData) {
		t.Fatal("round trip failed")
	}
	if _, err := e.Decrypt([]byte("other")); err != ErrInvalidPassword {
		t.Fatal("unexpected password error")
	}
	plain, err := k.ToPEM()
	if err != nil {
		t.Fatal(err)
	}
	for _, obj := range []any{k, *k, e, *e, plain, *plain, pem.NewBundle(plain)} {
		b, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		text := fmt.Sprintf("%v %+v %#v %s", obj, obj, obj, b)
		if strings.Contains(text, "42 42 42") || strings.Contains(text, "Kioq") || strings.Contains(text, string(pass)) || strings.Contains(text, "BEGIN") {
			t.Fatalf("unexpected key formatting for %T", obj)
		}
	}
	d := &e.wire.Algorithm.Params.KDF.Params
	for _, bad := range []derivation{{Salt: d.Salt, Iterations: 1000001}, {Salt: make([]byte, 1025), Iterations: 1}, {Salt: d.Salt, Iterations: 1, Length: 33}} {
		*d = bad
		if _, err := e.Decrypt(pass); err != ErrInvalidPassword {
			t.Fatal("invalid KDF parameters")
		}
	}
}

func TestRejectInvalidPSSParameters(t *testing.T) {
	// Zero salt, trailer 2, duplicate salt, SHA-256 with default SHA-1 MGF.
	for _, raw := range [][]byte{
		{48, 5, 162, 3, 2, 1, 0},
		{48, 5, 163, 3, 2, 1, 2},
		{48, 10, 162, 3, 2, 1, 1, 162, 3, 2, 1, 1},
		{48, 15, 160, 13, 48, 11, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1},
	} {
		u, err := asn1.FromDERExact(raw)
		if err != nil {
			t.Fatal(err)
		}
		seq, err := u.AsSequence()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewAlgorithmIdentifier(OIDRSASSAPSSEncryption, seq); err == nil {
			t.Error("expected invalid PSS parameters")
		}
	}
}

func TestRSAKeyDimensions(t *testing.T) {
	for _, tc := range []struct {
		bits     uint
		exponent int64
	}{{8193, 65537}, {2048, 1<<32 + 1}} {
		n := new(big.Int).Lsh(big.NewInt(1), tc.bits-1)
		n.SetBit(n, 0, 1)
		k, err := NewRSAPublicKey(n, big.NewInt(tc.exponent))
		if err == nil {
			_, err = k.Stdlib()
		}
		if err == nil {
			t.Fatal("RSA dimensions")
		}
	}
}
