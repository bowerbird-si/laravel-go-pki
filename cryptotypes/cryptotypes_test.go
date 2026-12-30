package cryptotypes

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
)

func TestAlgorithmIdentifierRoundTripAndValidation(t *testing.T) {
	algos := []*AlgorithmIdentifier{
		RSAEncryption(),
		SHA256WithRSA(),
		ECDSAWithSHA256(),
		Ed25519Alg(),
	}
	ecAlg, err := ECPublicKeyAlg(CurvePrime256v1)
	if err != nil {
		t.Fatalf("ECPublicKeyAlg: %v", err)
	}
	algos = append(algos, ecAlg)

	for _, a := range algos {
		der, err := a.ToDER()
		if err != nil {
			t.Fatalf("%s ToDER: %v", a.Name(), err)
		}
		u, err := asn1.FromDERExact(der)
		if err != nil {
			t.Fatalf("%s FromDER: %v", a.Name(), err)
		}
		seq, _ := u.AsSequence()
		dec, err := AlgorithmIdentifierFromASN1(seq)
		if err != nil {
			t.Fatalf("%s FromASN1: %v", a.Name(), err)
		}
		if !dec.Equal(a) {
			t.Fatalf("%s round-trip mismatch", a.Name())
		}
	}

	// RFC 4055 RSA without NULL preserves omission
	seqNoNull := asn1.NewSequence(asn1.MustObjectIdentifier(OIDSHA256WithRSAEncryption))
	decNoNull, err := AlgorithmIdentifierFromASN1(seqNoNull)
	if err != nil {
		t.Fatalf("RFC 4055 omitted NULL failed: %v", err)
	}
	if decNoNull.HasParams() {
		t.Fatalf("expected omitted params to be preserved")
	}

	// ECDSA SHA-2 treats explicit NULL as absent in PHP 1.7.
	seqBadEC := asn1.NewSequence(asn1.MustObjectIdentifier(OIDECDSAWithSHA256), asn1.NewNull())
	if got, err := AlgorithmIdentifierFromASN1(seqBadEC); err != nil || got.HasParams() {
		t.Fatalf("expected absent ECDSA parameters, got %v", err)
	}
}

func TestSignVerifyRSAECDSAEd25519(t *testing.T) {
	engine := DefaultCrypto()
	msg := []byte("synthetic PKI test message for example.test")

	// RSA 2048
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaPriv, err := PrivateKeyInfoFromStdlib(rsaKey)
	if err != nil {
		t.Fatalf("rsa PrivateKeyInfoFromStdlib: %v", err)
	}
	rsaPub, err := rsaPriv.PublicKeyInfo()
	if err != nil {
		t.Fatalf("rsa PublicKeyInfo: %v", err)
	}
	sig, err := engine.Sign(msg, rsaPriv, SHA256WithRSA())
	if err != nil {
		t.Fatalf("rsa Sign: %v", err)
	}
	ok, err := engine.Verify(msg, sig, rsaPub, SHA256WithRSA())
	if err != nil || !ok {
		t.Fatalf("rsa Verify = %v, %v", ok, err)
	}
	ok, _ = engine.Verify([]byte("tampered"), sig, rsaPub, SHA256WithRSA())
	if ok {
		t.Fatalf("rsa Verify succeeded on tampered message")
	}

	// ECDSA P-256
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecPriv, err := PrivateKeyInfoFromStdlib(ecKey)
	if err != nil {
		t.Fatalf("ec PrivateKeyInfoFromStdlib: %v", err)
	}
	ecPub, err := ecPriv.PublicKeyInfo()
	if err != nil {
		t.Fatalf("ec PublicKeyInfo: %v", err)
	}
	ecSig, err := engine.Sign(msg, ecPriv, ECDSAWithSHA256())
	if err != nil {
		t.Fatalf("ec Sign: %v", err)
	}
	ok, err = engine.Verify(msg, ecSig, ecPub, ECDSAWithSHA256())
	if err != nil || !ok {
		t.Fatalf("ec Verify = %v, %v", ok, err)
	}

	// Ed25519
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edPriv, err := PrivateKeyInfoFromStdlib(edKey)
	if err != nil {
		t.Fatalf("ed PrivateKeyInfoFromStdlib: %v", err)
	}
	edPub, err := edPriv.PublicKeyInfo()
	if err != nil {
		t.Fatalf("ed PublicKeyInfo: %v", err)
	}
	edSig, err := engine.Sign(msg, edPriv, Ed25519Alg())
	if err != nil {
		t.Fatalf("ed Sign: %v", err)
	}
	ok, err = engine.Verify(msg, edSig, edPub, Ed25519Alg())
	if err != nil || !ok {
		t.Fatalf("ed Verify = %v, %v", ok, err)
	}

	// Algorithm / key mismatch rejected
	if _, err := engine.Sign(msg, rsaPriv, ECDSAWithSHA256()); !errors.Is(err, ErrAlgorithmKeyMismatch) {
		t.Fatalf("expected ErrAlgorithmKeyMismatch, got %v", err)
	}
}

func TestBlockCipherRoundTrip(t *testing.T) {
	engine := DefaultCrypto()
	key := bytes.Repeat([]byte{0x42}, 16)
	iv := bytes.Repeat([]byte{0x11}, 16)
	algo, err := BlockCipher(OIDAES128CBC, iv)
	if err != nil {
		t.Fatalf("BlockCipher: %v", err)
	}
	plain := []byte("0123456789abcdef0123456789abcdef")
	ct, err := engine.Encrypt(plain, key, algo)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := engine.Decrypt(ct, key, algo)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted mismatch: %q", got)
	}
}
