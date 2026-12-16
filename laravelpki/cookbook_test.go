package laravelpki_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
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

func TestCookbookLaravelClientCertRoute(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	validity := x509.NewValidity(now.Add(-time.Hour), now.Add(24*time.Hour))

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(rootKey)
	rootPub, _ := rootPriv.PublicKeyInfo()

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafPriv, _ := cryptotypes.PrivateKeyInfoFromStdlib(leafKey)
	leafPub, _ := leafPriv.PublicKeyInfo()

	rootDN, _ := x501.NameFromString("CN=Example Client CA,C=BE")
	leafDN, _ := x501.NameFromString("CN=device-01.example.test,C=BE")

	rootCert, err := x509.NewTBSCertificate(rootDN, rootPub, rootDN, validity).
		WithSerialNumber(big.NewInt(1)).
		WithExtensions(
			x509.NewBasicConstraints(true, true, nil),
			x509.NewKeyUsage(true, x509.KeyUsageKeyCertSign),
		).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	leafCert, err := x509.NewTBSCertificate(leafDN, leafPub, rootDN, validity).
		WithSerialNumber(big.NewInt(2)).
		WithIssuerCertificate(rootCert).
		Sign(cryptotypes.ECDSAWithSHA256(), rootPriv, nil)
	if err != nil {
		t.Fatal(err)
	}

	rootPEM, err := rootCert.ToPEM()
	if err != nil {
		t.Fatal(err)
	}
	leafPEM, err := leafCert.ToPEM()
	if err != nil {
		t.Fatal(err)
	}

	type verifyRequest struct {
		ChainPEM string `json:"chain_pem"`
	}

	app, err := laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Packages: []laravel.Package{
			laravelpki.New(func(cfg *laravelpki.Config) {
				cfg.TrustAnchorsPEM = rootPEM.String()
				cfg.HardenedPolicy = true
				cfg.Now = func() time.Time { return now }
			}),
		},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Post("/certs/verify", func(req *web.Request) *web.Response {
					var body verifyRequest
					if err := json.NewDecoder(req.Request.Body).Decode(&body); err != nil {
						resp := web.JSON(map[string]string{"error": "invalid request"})
						resp.Status = http.StatusBadRequest
						return resp
					}
					res, err := laravelpki.From(req.Context()).ValidatePEMChain(body.ChainPEM)
					if err != nil {
						status := http.StatusUnprocessableEntity
						if errors.Is(err, x509.ErrPathValidation) {
							status = http.StatusForbidden
						}
						resp := web.JSON(map[string]string{"error": err.Error()})
						resp.Status = status
						return resp
					}
					return web.JSON(map[string]string{
						"subject": res.Certificate().TBSCertificate().Subject().String(),
					})
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}

	payload, _ := json.Marshal(verifyRequest{ChainPEM: leafPEM.String()})
	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/certs/verify", strings.NewReader(string(payload)))
	httpReq.Header.Set("Content-Type", "application/json")
	app.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
}
