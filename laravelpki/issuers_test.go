package laravelpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/x501"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

func TestIssuerCandidates(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	end := now.Add(time.Hour)
	expired := now.Add(-time.Hour)
	key := func() *cryptotypes.PrivateKeyInfo {
		raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := cryptotypes.PrivateKeyInfoFromStdlib(raw)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey, midKey, other := key(), key(), key()
	issue := func(subject string, k *cryptotypes.PrivateKeyInfo, until time.Time, serial int64, ca bool, extra ...x509.Extension) *x509.Certificate {
		dn, err := x501.NameFromString(subject)
		if err != nil {
			t.Fatal(err)
		}
		issuer, signer := "CN=Test CA", midKey
		if ca {
			issuer, signer = "CN=Test Root", rootKey
			extra = append(extra, x509.NewBasicConstraints(true, true, nil), x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign))
		}
		issuerDN, err := x501.NameFromString(issuer)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := k.PublicKeyInfo()
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.NewTBSCertificate(dn, pub, issuerDN, x509.NewValidity(now.Add(-2*time.Hour), until)).WithSerialNumber(big.NewInt(serial)).WithExtensions(extra...).Sign(cryptotypes.ECDSAWithSHA256(), signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	root := issue("CN=Test Root", rootKey, end, 1, true)
	oldRoot := issue("CN=Test Root", rootKey, expired, 2, true)
	mid := issue("CN=Test CA", midKey, end, 3, true)
	old := issue("CN=Test CA", midKey, expired, 4, true)
	alternate := issue("CN=Test CA", other, end, 5, true)
	skipped := issue("CN=a"+strings.Repeat("\u0301", 32), other, end, 6, true)
	dns, _ := x509.NewDNSName("leaf.example.test")
	var names []*x509.GeneralName
	for range 200 {
		names = append(names, dns)
	}
	leaf := issue("CN=Test Leaf", other, end, 7, false, x509.NewSubjectAlternativeName(false, x509.NewGeneralNames(names...)))
	var excluded []x509.GeneralSubtree
	otherDNS, _ := x509.NewDNSName("other.test")
	ip, _ := x509.NewIPAddressFromOctets([]byte{10, 0, 0, 0, 255, 0, 0, 0})
	dn, _ := x501.NameFromString("CN=Other")
	dir, _ := x509.NewDirectoryName(dn)
	for range 200 {
		excluded = append(excluded, x509.GeneralSubtree{Base: otherDNS})
	}
	for range 100 {
		excluded = append(excluded, x509.GeneralSubtree{Base: ip})
	}
	for range 50 {
		excluded = append(excluded, x509.GeneralSubtree{Base: dir})
	}
	constrained := issue("CN=Test CA", midKey, end, 8, true, x509.NewNameConstraints(true, nil, excluded))
	bundle := x509.NewCertificateBundle
	validate := func(anchors, issuers *x509.CertificateBundle) error {
		svc := Service{config: DefaultConfig(), now: func() time.Time { return now }, anchors: anchors}
		_, err := svc.ValidateCertificate(leaf, issuers)
		return err
	}
	for _, tc := range []struct {
		name             string
		anchors, issuers *x509.CertificateBundle
	}{
		{"renewed intermediate", bundle(root), bundle(old, mid)},
		{"renewed root", bundle(oldRoot, root), bundle(mid)},
		{"new key", bundle(root), bundle(alternate, mid)},
		{"trusted intermediate", bundle(mid, root), bundle(mid)},
		{"name preparation", bundle(skipped, root), bundle(skipped, mid)},
		{"mixed subtrees", bundle(root), bundle(constrained)},
	} {
		if err := validate(tc.anchors, tc.issuers); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if _, err := x509.BuildAllPathsToTarget(skipped, bundle(root), nil); err == nil {
		t.Error("expected target name error")
	}
	denied := issue("CN=Test CA", midKey, end, 9, true, x509.NewNameConstraints(true, nil, append(excluded, x509.GeneralSubtree{Base: dns})))
	// Each path fits by itself. A second full comparison pass exceeds the shared limit.
	single := validate(bundle(root), bundle(denied))
	combined := validate(bundle(root), bundle(denied, constrained))
	if single == nil || combined == nil || single.Error() != combined.Error() {
		t.Fatalf("shared limit: first %v, got %v", single, combined)
	}
	first := validate(bundle(root), bundle(old))
	both := validate(bundle(root), bundle(old, alternate))
	if first == nil || both == nil || first.Error() != both.Error() {
		t.Fatalf("first error %v, got %v", first, both)
	}
	p, err := root.ToPEM()
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.TrustAnchorsPEM = strings.Repeat(p.String()+"\n", 101)
	anchors, err := cfg.loadTrustAnchors()
	if err != nil || anchors.Len() != 101 {
		t.Fatalf("load trust store: %v", err)
	}
	cfg.MaxTrustAnchors = 101
	cfg.TrustAnchors = []*x509.Certificate{root}
	if _, err := cfg.loadTrustAnchors(); err == nil {
		t.Fatal("combined trust store limit")
	}
}
