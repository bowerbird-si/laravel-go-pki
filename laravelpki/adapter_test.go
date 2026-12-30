package laravelpki_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/laravelpki"
	"github.com/bowerbird-si/laravel-go-pki/x501"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

func buildSyntheticChain(t *testing.T, now time.Time) (rootPEM, leafPEM, csrPEM string) {
	t.Helper()
	rootRaw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(rootRaw)
	rootPub, _ := rootPriv.PublicKeyInfo()

	leafRaw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(leafRaw)
	leafPub, _ := leafPriv.PublicKeyInfo()

	val := x509.NewValidity(now.Add(-time.Hour), now.Add(24*time.Hour))
	rootDN, _ := x501.NameFromString("CN=Laravel Test Root CA,O=Example Org,C=BE")
	leafDN, _ := x501.NameFromString("CN=client.example.test,O=Example Org,C=BE")

	rootCert, err := x509.NewTBSCertificate(rootDN, rootPub, rootDN, val).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(
			x509.NewBasicConstraints(true, true, nil),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
			x509.NewSubjectKeyIdentifier(false, rootPub.KeyIdentifier()),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatalf("sign root: %v", err)
	}

	leafCert, err := x509.NewTBSCertificate(leafDN, leafPub, rootDN, val).
		WithSerialNumber(big.NewInt(2)).
		WithIssuerCertificate(rootCert).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatalf("sign leaf: %v", err)
	}

	csr, err := x509.NewCertificationRequestInfo(leafDN, leafPub).
		Sign(cryptotypes.ECDSAWithSHA256(), leafPriv, nil)
	if err != nil {
		t.Fatalf("sign csr: %v", err)
	}

	rp, _ := rootCert.ToPEM()
	lp, _ := leafCert.ToPEM()
	cp, _ := csr.ToPEM()
	return rp.String(), lp.String(), cp.String()
}

func TestLaravelAdapterEndToEnd(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	rootPEM, leafPEM, csrPEM := buildSyntheticChain(t, now)

	env := config.NewEnv(map[string]string{
		"PKI_TRUST_ANCHORS_PEM": rootPEM,
		"PKI_HARDENED_POLICY":   "true",
		"PKI_MAX_PATH_LENGTH":   "3",
		"PKI_MAX_CERTIFICATES":  "1",
	})

	pkg := laravelpki.New(func(cfg *laravelpki.Config) {
		cfg.Now = func() time.Time { return now }
	})

	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   laraveltest.Config(),
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Post("/pki/verify-cert", func(req *web.Request) *web.Response {
					svc := laravelpki.From(req.Context())
					if _, limitErr := svc.ValidatePEMChain(leafPEM + "\n" + leafPEM); limitErr == nil || !strings.Contains(limitErr.Error(), "too many peer certificate blocks") {
						t.Error("expected configured certificate limit")
					}
					res, err := svc.ValidatePEMChain(leafPEM)
					if err != nil {
						resp := web.JSON(map[string]any{"error": err.Error()})
						resp.Status = http.StatusUnprocessableEntity
						return resp
					}
					return web.JSON(map[string]any{
						"subject": res.Certificate().TBSCertificate().Subject().String(),
					})
				})
				r.Post("/pki/verify-csr", func(req *web.Request) *web.Response {
					svc := laravelpki.From(req.Context())
					csr, err := svc.ValidateCSR(csrPEM)
					if err != nil {
						resp := web.JSON(map[string]any{"error": err.Error()})
						resp.Status = http.StatusUnprocessableEntity
						return resp
					}
					return web.JSON(map[string]any{
						"subject": csr.Info().Subject().String(),
					})
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}

	// Verify certificate endpoint
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pki/verify-cert", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "client.example.test") {
		t.Fatalf("verify-cert: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Verify CSR endpoint
	rec2 := httptest.NewRecorder()
	app.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/pki/verify-csr", nil))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "client.example.test") {
		t.Fatalf("verify-csr: status=%d body=%s", rec2.Code, rec2.Body.String())
	}
}

func TestConfigValidation(t *testing.T) {
	bad := laravelpki.DefaultConfig()
	if bad.MaxCertificates != 100 {
		t.Fatal("certificate default")
	}
	bad.MaxPathLength = -1
	if err := bad.Validate(); err == nil {
		t.Fatalf("expected error for negative MaxPathLength")
	}
	badOID := laravelpki.DefaultConfig()
	badOID.AdditionalCriticalExtensions = []string{"not-an-oid"}
	if err := badOID.Validate(); err == nil {
		t.Fatalf("expected error for invalid OID")
	}
}
