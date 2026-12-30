package pki_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-pki/asn1"
	"github.com/bowerbird-si/laravel-go-pki/cryptotypes"
	"github.com/bowerbird-si/laravel-go-pki/pem"
	"github.com/bowerbird-si/laravel-go-pki/x501"
	"github.com/bowerbird-si/laravel-go-pki/x509"
)

type fixtureFile struct {
	Cases []map[string]any `json:"cases"`
}

func loadFixtureCases(t *testing.T, name string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "conformance", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	var f fixtureFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("unmarshal fixture %s: %v", name, err)
	}
	return f.Cases
}

func strField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func boolField(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}

func intField(m map[string]any, key string) int {
	v, _ := m[key].(float64)
	return int(v)
}

func mapField(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}

func strSliceField(m map[string]any, key string) []string {
	raw, _ := m[key].([]any)
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func checkFixtureExtensions(t *testing.T, exts *x509.Extensions, out map[string]any) {
	t.Helper()
	want := out["extensions"].([]any)
	got := exts.All()
	if len(got) != len(want) {
		t.Fatalf("got %d extensions, want %d", len(got), len(want))
	}
	for i, ext := range got {
		entry := want[i].(map[string]any)
		if ext.OID() != strField(entry, "oid") || ext.Critical() != boolField(entry, "critical") {
			t.Fatalf("extension %d: got %s critical=%t, want %v", i, ext.OID(), ext.Critical(), entry)
		}
	}
}

func checkFixtureValidity(t *testing.T, start, end time.Time, out map[string]any) {
	t.Helper()
	if !start.Equal(parseFixtureTime(t, strField(out, "not_before"))) ||
		!end.Equal(parseFixtureTime(t, strField(out, "not_after"))) {
		t.Fatalf("unexpected validity period %v to %v", start, end)
	}
}

func decodeHex(t *testing.T, h string) []byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", h, err)
	}
	return b
}

func parseFixtureTime(t *testing.T, s string) time.Time {
	t.Helper()
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, s); err == nil {
			return parsed.UTC()
		}
	}
	t.Fatalf("cannot parse time %q", s)
	return time.Time{}
}

// TestConformanceASN1 verifies all 65 ASN.1 PHP parity fixtures.
func TestConformanceASN1(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "asn1.json") {
		id := strField(tc, "id")
		t.Run(id, func(t *testing.T) {
			op := strField(tc, "op")
			out := mapField(tc, "out")
			wantOK := boolField(out, "ok")

			switch op {
			case "asn1_decode":
				raw := decodeHex(t, strField(tc, "der_hex"))
				limits := asn1.DefaultLimits()
				if d := intField(tc, "max_nesting_depth"); d > 0 {
					limits.MaxNestingDepth = d
				}
				u, consumed, err := asn1.FromDERAt(raw, 0, limits)
				if id == "asn1-decode-indefinite-seq" {
					// Deliberate strict-DER security hardening (parity.toml asn1.indefinite_length):
					// reject BER indefinite lengths (0x80) across all DER decoders.
					if !errors.Is(err, asn1.ErrDecode) {
						t.Fatalf("case %s: expected asn1.ErrDecode for indefinite-length DER, got err=%v", id, err)
					}
					return
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected decode error, succeeded with %T", id, u.Element())
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected decode error: %v", id, err)
				}
				if wantConsumed := intField(out, "consumed"); consumed != wantConsumed {
					t.Fatalf("case %s: consumed = %d, want %d", id, consumed, wantConsumed)
				}
				reenc, err := u.ToDER()
				if err != nil {
					t.Fatalf("case %s: re-encode error: %v", id, err)
				}
				if wantDER := strField(out, "der_hex"); wantDER != "" && hex.EncodeToString(reenc) != wantDER {
					t.Fatalf("case %s: re-encoded DER = %x, want %s", id, reenc, wantDER)
				}
				if elMap := mapField(out, "element"); elMap != nil {
					if int(u.TypeClass()) != intField(elMap, "class") {
						t.Fatalf("case %s: class = %d, want %d", id, u.TypeClass(), intField(elMap, "class"))
					}
					if u.Tag() != intField(elMap, "tag") {
						t.Fatalf("case %s: tag = %d, want %d", id, u.Tag(), intField(elMap, "tag"))
					}
					if u.Element().IsConstructed() != boolField(elMap, "constructed") {
						t.Fatalf("case %s: constructed = %v, want %v", id, u.Element().IsConstructed(), boolField(elMap, "constructed"))
					}
					if u.Element().HasIndefiniteLength() != boolField(elMap, "indefinite") {
						t.Fatalf("case %s: indefinite = %v, want %v", id, u.Element().HasIndefiniteLength(), boolField(elMap, "indefinite"))
					}
					if wantNum := strField(elMap, "number"); wantNum != "" {
						iv, err := u.AsInteger()
						if err != nil {
							iv, err = u.AsEnumerated()
						}
						if err != nil || iv.String() != wantNum {
							t.Fatalf("case %s: integer = %v, want %s (err=%v)", id, iv, wantNum, err)
						}
					}
					if wantOID := strField(elMap, "oid"); wantOID != "" {
						oidEl, err := u.AsObjectIdentifier()
						if err != nil {
							oidEl, err = u.AsRelativeOID()
						}
						if err != nil || oidEl.OID() != wantOID {
							t.Fatalf("case %s: oid = %v, want %s (err=%v)", id, oidEl, wantOID, err)
						}
					}
					if wantTime := strField(elMap, "iso"); wantTime != "" {
						gotTime, err := u.AsTime()
						if err != nil {
							t.Fatalf("case %s: AsTime error: %v", id, err)
						}
						wantT := parseFixtureTime(t, wantTime)
						if !gotTime.Equal(wantT) {
							t.Fatalf("case %s: time = %s, want %s", id, gotTime.Format(time.RFC3339Nano), wantT.Format(time.RFC3339Nano))
						}
					}
				}

			case "asn1_encode":
				el, err := buildASN1FromSpec(t, mapField(tc, "spec"))
				if !wantOK {
					if err == nil {
						_, err = el.ToDER()
					}
					if err == nil {
						t.Fatalf("case %s: expected encode error, got nil", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: build spec error: %v", id, err)
				}
				der, err := el.ToDER()
				if err != nil {
					t.Fatalf("case %s: ToDER error: %v", id, err)
				}
				if hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER = %x, want %s", id, der, strField(out, "der_hex"))
				}

			case "asn1_flags":
				raw := decodeHex(t, strField(tc, "bytes_hex"))
				bs := asn1.NewBitString(raw, uint8(intField(tc, "unused_bits")))
				f := asn1.FlagsFromBitString(bs, intField(tc, "width"))
				if fmt.Sprintf("%d", f.Mask()) != strField(out, "number") {
					t.Fatalf("case %s: flags number = %d, want %s", id, f.Mask(), strField(out, "number"))
				}
				indices, _ := tc["test_indices"].([]any)
				wantTests, _ := out["tests"].([]any)
				for i, idxAny := range indices {
					got, err := f.Test(int(idxAny.(float64)))
					if err != nil {
						t.Fatalf("case %s: Test(%v) err: %v", id, idxAny, err)
					}
					if got != wantTests[i].(bool) {
						t.Fatalf("case %s: Test(%v) = %v, want %v", id, idxAny, got, wantTests[i])
					}
				}
				rtDER, err := f.BitString().ToDER()
				if err != nil || hex.EncodeToString(rtDER) != strField(out, "roundtrip_der_hex") {
					t.Fatalf("case %s: roundtrip = %x, want %s (err=%v)", id, rtDER, strField(out, "roundtrip_der_hex"), err)
				}

			case "asn1_real_parse":
				var r *asn1.Real
				var err error
				if s, ok := tc["from_string"].(string); ok {
					r, err = asn1.RealFromString(s)
				} else if fv, ok := tc["from_float"].(float64); ok {
					r, err = asn1.RealFromFloat(fv)
				} else if dh := strField(tc, "der_hex"); dh != "" {
					u, derr := asn1.FromDERExact(decodeHex(t, dh))
					if derr == nil {
						r, err = u.AsReal()
					} else {
						err = derr
					}
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				m, _ := r.Mantissa()
				e, _ := r.Exponent()
				if m.String() != strField(out, "mantissa") || e.String() != strField(out, "exponent") || r.Base() != intField(out, "base") {
					t.Fatalf("case %s: got (%s, %s, base %d), want (%s, %s, base %d)",
						id, m, e, r.Base(), strField(out, "mantissa"), strField(out, "exponent"), intField(out, "base"))
				}
				if wantNR3, ok := out["nr3"].(string); ok {
					gotNR3, err := r.NR3()
					if err != nil || gotNR3 != wantNR3 {
						t.Fatalf("case %s: NR3 = %q, want %q (err=%v)", id, gotNR3, wantNR3, err)
					}
				}
				der, err := r.ToDER()
				if err != nil || hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER = %x, want %s (err=%v)", id, der, strField(out, "der_hex"), err)
				}

			case "asn1_set_sort":
				u, err := asn1.FromDERExact(decodeHex(t, strField(tc, "der_hex")))
				if err != nil {
					t.Fatalf("case %s: decode set: %v", id, err)
				}
				set, err := u.AsSet()
				if err != nil {
					t.Fatalf("case %s: AsSet: %v", id, err)
				}
				var sorted *asn1.Set
				if strField(tc, "mode") == "set" {
					sorted = set.SortedSet()
				} else {
					sorted, err = set.SortedSetOf()
					if err != nil {
						t.Fatalf("case %s: SortedSetOf: %v", id, err)
					}
				}
				der, err := sorted.ToDER()
				if err != nil || hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: sorted DER = %x, want %s (err=%v)", id, der, strField(out, "der_hex"), err)
				}

			default:
				t.Fatalf("unhandled asn1 op %q in case %s", op, id)
			}
		})
	}
}

func buildASN1FromSpec(t *testing.T, spec map[string]any) (asn1.Element, error) {
	t.Helper()
	switch strField(spec, "kind") {
	case "boolean":
		return asn1.NewBoolean(boolField(spec, "value")), nil
	case "integer":
		return asn1.NewIntegerString(strField(spec, "value"))
	case "enumerated":
		iv, err := asn1.NewIntegerString(strField(spec, "value"))
		if err != nil {
			return nil, err
		}
		return asn1.NewEnumeratedBig(iv.BigInt()), nil
	case "null":
		return asn1.NewNull(), nil
	case "octet_string":
		return asn1.NewOctetString(decodeHex(t, strField(spec, "bytes_hex"))), nil
	case "bit_string":
		return asn1.NewBitString(decodeHex(t, strField(spec, "bytes_hex")), uint8(intField(spec, "unused_bits"))), nil
	case "oid":
		return asn1.NewObjectIdentifier(strField(spec, "oid"))
	case "relative_oid":
		return asn1.NewRelativeOID(strField(spec, "oid"))
	case "utf8_string":
		return asn1.NewUTF8String(strField(spec, "value"))
	case "printable_string":
		return asn1.NewPrintableString(strField(spec, "value"))
	case "ia5_string":
		return asn1.NewIA5String(strField(spec, "value"))
	case "numeric_string":
		return asn1.NewNumericString(strField(spec, "value"))
	case "visible_string":
		return asn1.NewVisibleString(strField(spec, "value"))
	case "bmp_string":
		return asn1.NewBMPString(decodeHex(t, strField(spec, "bytes_hex")))
	case "universal_string":
		return asn1.NewUniversalString(decodeHex(t, strField(spec, "bytes_hex")))
	case "sequence":
		rawElems, _ := spec["elements"].([]any)
		elems := make([]asn1.Element, len(rawElems))
		for i, e := range rawElems {
			el, err := buildASN1FromSpec(t, e.(map[string]any))
			if err != nil {
				return nil, err
			}
			elems[i] = el
		}
		return asn1.NewSequence(elems...), nil
	case "explicit_tag":
		inner, err := buildASN1FromSpec(t, mapField(spec, "inner"))
		if err != nil {
			return nil, err
		}
		return asn1.NewExplicitlyTagged(intField(spec, "tag"), inner), nil
	case "implicit_tag":
		inner, err := buildASN1FromSpec(t, mapField(spec, "inner"))
		if err != nil {
			return nil, err
		}
		return asn1.NewImplicitlyTagged(intField(spec, "tag"), inner), nil
	default:
		return nil, fmt.Errorf("unknown spec kind %q", strField(spec, "kind"))
	}
}

// TestConformancePEM verifies all 7 PEM PHP parity fixtures.
func TestConformancePEM(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "pem.json") {
		id := strField(tc, "id")
		t.Run(id, func(t *testing.T) {
			op := strField(tc, "op")
			out := mapField(tc, "out")
			wantOK := boolField(out, "ok")

			switch op {
			case "pem_parse":
				p, err := pem.FromString(strField(tc, "pem"))
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if p.Type() != strField(out, "type") {
					t.Fatalf("case %s: type = %q, want %q", id, p.Type(), strField(out, "type"))
				}
				if hex.EncodeToString(p.Data()) != strField(out, "data_hex") {
					t.Fatalf("case %s: data mismatch", id)
				}
				if p.Encode() != strField(out, "reencoded") {
					t.Fatalf("case %s: reencoded = %q, want %q", id, p.Encode(), strField(out, "reencoded"))
				}

			case "pem_bundle_parse":
				b, err := pem.BundleFromString(strField(tc, "pem"))
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if b.Len() != intField(out, "count") {
					t.Fatalf("case %s: count = %d, want %d", id, b.Len(), intField(out, "count"))
				}
				if b.Encode() != strField(out, "reencoded") {
					t.Fatalf("case %s: reencoded mismatch", id)
				}

			default:
				t.Fatalf("unhandled pem op %q", op)
			}
		})
	}
}

// TestConformanceCryptoTypes verifies all 33 CryptoTypes PHP parity fixtures.
func TestConformanceCryptoTypes(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "crypto_types.json") {
		id := strField(tc, "id")
		t.Run(id, func(t *testing.T) {
			op := strField(tc, "op")
			out := mapField(tc, "out")
			wantOK := boolField(out, "ok")

			switch op {
			case "algo_decode":
				u, err := asn1.FromDERExact(decodeHex(t, strField(tc, "der_hex")))
				var ai *cryptotypes.AlgorithmIdentifier
				if err == nil {
					var seq *asn1.Sequence
					seq, err = u.AsSequence()
					if err == nil {
						ai, err = cryptotypes.AlgorithmIdentifierFromASN1(seq)
					}
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if ai.OID() != strField(out, "oid") {
					t.Fatalf("case %s: oid = %q, want %q", id, ai.OID(), strField(out, "oid"))
				}
				if wantName := strField(out, "name"); wantName != "" && ai.Name() != wantName {
					t.Fatalf("case %s: name = %q, want %q", id, ai.Name(), wantName)
				}
				der, err := ai.ToDER()
				if err != nil || hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER = %x, want %s (err=%v)", id, der, strField(out, "der_hex"), err)
				}

			case "spki_decode":
				p, err := pem.FromString(strField(tc, "pem"))
				var spki *cryptotypes.PublicKeyInfo
				if err == nil {
					spki, err = cryptotypes.PublicKeyInfoFromPEM(p)
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if spki.AlgorithmIdentifier().OID() != strField(out, "oid") {
					t.Fatalf("case %s: oid = %q, want %q", id, spki.AlgorithmIdentifier().OID(), strField(out, "oid"))
				}
				if hex.EncodeToString(spki.KeyIdentifier()) != strField(out, "key_id_hex") {
					t.Fatalf("case %s: key_id = %x, want %s", id, spki.KeyIdentifier(), strField(out, "key_id_hex"))
				}
				if hex.EncodeToString(spki.KeyIdentifier64()) != strField(out, "key_id64_hex") {
					t.Fatalf("case %s: key_id64 = %x, want %s", id, spki.KeyIdentifier64(), strField(out, "key_id64_hex"))
				}
				der, err := spki.ToDER()
				if err != nil || hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER mismatch (err=%v)", id, err)
				}
				if wantMod := strField(out, "modulus"); wantMod != "" {
					rk, err := spki.RSAPublicKey()
					if err != nil || rk.Modulus().String() != wantMod || rk.PublicExponent().String() != strField(out, "public_exponent") {
						t.Fatalf("case %s: RSA public key mismatch (err=%v)", id, err)
					}
				}

			case "pkcs8_decode":
				p, err := pem.FromString(strField(tc, "pem"))
				var pki *cryptotypes.PrivateKeyInfo
				if err == nil {
					pki, err = cryptotypes.PrivateKeyInfoFromPEM(p)
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if pki.Version() != intField(out, "version") {
					t.Fatalf("case %s: version = %d, want %d", id, pki.Version(), intField(out, "version"))
				}
				if pki.AlgorithmIdentifier().OID() != strField(out, "oid") {
					t.Fatalf("case %s: oid = %q, want %q", id, pki.AlgorithmIdentifier().OID(), strField(out, "oid"))
				}
				der, err := pki.ToDER()
				if err != nil || hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER mismatch (err=%v)", id, err)
				}
				if wantKid := strField(out, "public_key_id_hex"); wantKid != "" {
					pub, err := pki.PublicKeyInfo()
					if err != nil {
						t.Fatalf("case %s: PublicKeyInfo: %v", id, err)
					}
					if hex.EncodeToString(pub.KeyIdentifier()) != wantKid {
						t.Fatalf("case %s: derived key_id = %x, want %s", id, pub.KeyIdentifier(), wantKid)
					}
				}

			case "signature_decode":
				algo, err := cryptotypes.SignatureAlgorithm(strField(tc, "algo_oid"))
				var sig *cryptotypes.Signature
				if err == nil {
					sig, err = cryptotypes.SignatureFromData(decodeHex(t, strField(tc, "sig_hex")), algo)
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if hex.EncodeToString(sig.Bytes()) != strField(out, "bit_string_hex") {
					t.Fatalf("case %s: sig bytes mismatch", id)
				}
				if wantR := strField(out, "r"); wantR != "" {
					if sig.R().String() != wantR || sig.S().String() != strField(out, "s") {
						t.Fatalf("case %s: ECDSA (r,s) = (%v,%v), want (%s,%s)", id, sig.R(), sig.S(), wantR, strField(out, "s"))
					}
				}

			default:
				t.Fatalf("unhandled crypto_types op %q", op)
			}
		})
	}
}

// TestConformanceCryptoBridge verifies all 13 CryptoBridge PHP parity fixtures.
func TestConformanceCryptoBridge(t *testing.T) {
	engine := cryptotypes.DefaultCrypto()
	for _, tc := range loadFixtureCases(t, "crypto_bridge.json") {
		id := strField(tc, "id")
		t.Run(id, func(t *testing.T) {
			op := strField(tc, "op")
			out := mapField(tc, "out")
			wantOK := boolField(out, "ok")

			switch op {
			case "crypto_sign":
				data := decodeHex(t, strField(tc, "data_hex"))
				privPEM, err := pem.FromString(strField(tc, "private_key_pem"))
				if err != nil {
					t.Fatalf("case %s: priv PEM: %v", id, err)
				}
				priv, err := cryptotypes.PrivateKeyInfoFromPEM(privPEM)
				if err != nil {
					t.Fatalf("case %s: priv parse: %v", id, err)
				}
				pubPEM, err := pem.FromString(strField(tc, "public_key_pem"))
				if err != nil {
					t.Fatalf("case %s: pub PEM: %v", id, err)
				}
				pub, err := cryptotypes.PublicKeyInfoFromPEM(pubPEM)
				if err != nil {
					t.Fatalf("case %s: pub parse: %v", id, err)
				}
				algo, err := cryptotypes.SignatureAlgorithm(strField(tc, "algo_oid"))
				if err != nil {
					t.Fatalf("case %s: algo: %v", id, err)
				}
				sig, err := engine.Sign(data, priv, algo)
				if err != nil {
					t.Fatalf("case %s: Sign: %v", id, err)
				}
				// RSA PKCS#1 v1.5, Ed25519, and Ed448 are all deterministic — check exact bytes!
				if wantSig := strField(out, "sig_hex"); wantSig != "" && hex.EncodeToString(sig.Bytes()) != wantSig {
					t.Fatalf("case %s: signature = %x, want %s", id, sig.Bytes(), wantSig)
				}
				ok, err := engine.Verify(data, sig, pub, algo)
				if err != nil || ok != boolField(out, "verified") {
					t.Fatalf("case %s: Verify = %v, %v", id, ok, err)
				}

			case "crypto_verify":
				data := decodeHex(t, strField(tc, "data_hex"))
				pubPEM, _ := pem.FromString(strField(tc, "public_key_pem"))
				pub, err := cryptotypes.PublicKeyInfoFromPEM(pubPEM)
				if err != nil {
					t.Fatalf("case %s: pub parse: %v", id, err)
				}
				algo, err := cryptotypes.SignatureAlgorithm(strField(tc, "algo_oid"))
				if err != nil {
					t.Fatalf("case %s: algo: %v", id, err)
				}
				sig, err := cryptotypes.SignatureFromData(decodeHex(t, strField(tc, "sig_hex")), algo)
				var verified bool
				if err == nil {
					verified, err = engine.Verify(data, sig, pub, algo)
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if verified != boolField(out, "verified") {
					t.Fatalf("case %s: verified = %v, want %v", id, verified, boolField(out, "verified"))
				}

			case "crypto_cipher":
				u, err := asn1.FromDERExact(decodeHex(t, strField(tc, "algo_der_hex")))
				if err != nil {
					t.Fatalf("case %s: algo DER: %v", id, err)
				}
				seq, _ := u.AsSequence()
				algo, err := cryptotypes.AlgorithmIdentifierFromASN1(seq)
				if err != nil {
					t.Fatalf("case %s: algo parse: %v", id, err)
				}
				key := decodeHex(t, strField(tc, "key_hex"))
				plain := decodeHex(t, strField(tc, "plaintext_hex"))
				ct, err := engine.Encrypt(plain, key, algo)
				if err != nil {
					t.Fatalf("case %s: Encrypt: %v", id, err)
				}
				if hex.EncodeToString(ct) != strField(out, "ciphertext_hex") {
					t.Fatalf("case %s: ciphertext = %x, want %s", id, ct, strField(out, "ciphertext_hex"))
				}
				dec, err := engine.Decrypt(ct, key, algo)
				if err != nil {
					t.Fatalf("case %s: Decrypt: %v", id, err)
				}
				if hex.EncodeToString(dec) != strField(out, "decrypted_hex") {
					t.Fatalf("case %s: decrypted mismatch", id)
				}

			default:
				t.Fatalf("unhandled crypto_bridge op %q", op)
			}
		})
	}
}

// TestConformanceX501 verifies all 15 X.501 DN & StringPrep PHP parity fixtures.
func TestConformanceX501(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "x501.json") {
		id := strField(tc, "id")
		t.Run(id, func(t *testing.T) {
			op := strField(tc, "op")
			out := mapField(tc, "out")
			wantOK := boolField(out, "ok")

			switch op {
			case "dn_parse":
				n, err := x501.NameFromString(strField(tc, "dn"))
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if n.String() != strField(out, "string") {
					t.Fatalf("case %s: String() = %q, want %q", id, n.String(), strField(out, "string"))
				}
				der, err := n.ToDER()
				if err != nil {
					t.Fatalf("case %s: ToDER: %v", id, err)
				}
				if hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER = %x, want %s", id, der, strField(out, "der_hex"))
				}

			case "dn_escape":
				got := x501.EscapeDNString(strField(tc, "raw"))
				if got != strField(out, "escaped") {
					t.Fatalf("case %s: escaped = %q, want %q", id, got, strField(out, "escaped"))
				}

			case "name_equals":
				a, err := x501.NameFromString(strField(tc, "dn_a"))
				if err != nil {
					t.Fatalf("case %s: dn_a: %v", id, err)
				}
				b, err := x501.NameFromString(strField(tc, "dn_b"))
				if err != nil {
					t.Fatalf("case %s: dn_b: %v", id, err)
				}
				eq, err := a.Equals(b)
				if err != nil {
					t.Fatalf("case %s: Equals: %v", id, err)
				}
				if eq != boolField(out, "equals") {
					t.Fatalf("case %s: equals = %v, want %v", id, eq, boolField(out, "equals"))
				}

			case "stringprep":
				got, err := x501.PrepareString(intField(tc, "string_type"), decodeHex(t, strField(tc, "input_hex")), boolField(tc, "case_fold"))
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error, got %q", id, got)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if hex.EncodeToString([]byte(got)) != strField(out, "prepared_hex") {
					t.Fatalf("case %s: prepared = %q (%x), want %q (%s)", id, got, []byte(got), strField(out, "prepared_utf8"), strField(out, "prepared_hex"))
				}

			default:
				t.Fatalf("unhandled x501 op %q", op)
			}
		})
	}
}

// TestConformanceX509CertExt verifies all 42 X.509 Certificate, Extension, and GeneralName fixtures.
func TestConformanceX509CertExt(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "x509_cert_ext.json") {
		id := strField(tc, "id")
		t.Run(id, func(t *testing.T) {
			op := strField(tc, "op")
			out := mapField(tc, "out")
			wantOK := boolField(out, "ok")

			switch op {
			case "general_name_decode":
				u, err := asn1.FromDERExact(decodeHex(t, strField(tc, "der_hex")))
				var gn *x509.GeneralName
				if err == nil {
					var te asn1.TaggedElement
					te, err = u.AsTagged()
					if err == nil {
						gn, err = x509.GeneralNameFromASN1(te)
					}
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				if gn.Tag() != intField(out, "tag") {
					t.Fatalf("case %s: tag = %d, want %d", id, gn.Tag(), intField(out, "tag"))
				}
				el, err := gn.ToASN1()
				if err != nil {
					t.Fatalf("case %s: ToASN1: %v", id, err)
				}
				der, err := el.ToDER()
				if err != nil || hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER = %x, want %s (err=%v)", id, der, strField(out, "der_hex"), err)
				}

			case "extension_decode":
				u, err := asn1.FromDERExact(decodeHex(t, strField(tc, "der_hex")))
				var ext x509.Extension
				if err == nil {
					var seq *asn1.Sequence
					seq, err = u.AsSequence()
					if err == nil {
						ext, err = x509.ExtensionFromASN1(seq)
					}
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				extOut := mapField(out, "extension")
				if ext.OID() != strField(extOut, "oid") {
					t.Fatalf("case %s: oid = %q, want %q", id, ext.OID(), strField(extOut, "oid"))
				}
				if ext.Critical() != boolField(extOut, "critical") {
					t.Fatalf("case %s: critical = %v, want %v", id, ext.Critical(), boolField(extOut, "critical"))
				}
				seq, err := ext.ToASN1()
				if err != nil {
					t.Fatalf("case %s: ToASN1: %v", id, err)
				}
				der, err := seq.ToDER()
				if err != nil || hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER = %x, want %s (err=%v)", id, der, strField(out, "der_hex"), err)
				}

			case "cert_decode":
				var raw []byte
				var err error
				if pStr := strField(tc, "pem"); pStr != "" {
					var p *pem.PEM
					p, err = pem.FromString(pStr)
					if err == nil {
						raw = p.Data()
					}
				} else {
					raw = decodeHex(t, strField(tc, "der_hex"))
				}
				var cert *x509.Certificate
				if err == nil {
					cert, err = x509.CertificateFromDER(raw)
				}
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				tbs := cert.TBSCertificate()
				if tbs.Version() != intField(out, "version") {
					t.Fatalf("case %s: version = %d, want %d", id, tbs.Version(), intField(out, "version"))
				}
				if tbs.SerialNumber().String() != strField(out, "serial") {
					t.Fatalf("case %s: serial = %s, want %s", id, tbs.SerialNumber(), strField(out, "serial"))
				}
				if cert.SignatureAlgorithm().OID() != strField(out, "signature_algo_oid") {
					t.Fatalf("case %s: sigAlgo = %s, want %s", id, cert.SignatureAlgorithm().OID(), strField(out, "signature_algo_oid"))
				}
				if tbs.Issuer().String() != strField(out, "issuer") {
					t.Fatalf("case %s: issuer = %q, want %q", id, tbs.Issuer().String(), strField(out, "issuer"))
				}
				if tbs.Subject().String() != strField(out, "subject") {
					t.Fatalf("case %s: subject = %q, want %q", id, tbs.Subject().String(), strField(out, "subject"))
				}
				if hex.EncodeToString(tbs.SubjectPublicKeyInfo().KeyIdentifier()) != strField(out, "spki_key_id_hex") {
					t.Fatalf("case %s: spki key id mismatch", id)
				}
				checkFixtureValidity(t, tbs.Validity().NotBefore.Value(), tbs.Validity().NotAfter.Value(), out)
				checkFixtureExtensions(t, tbs.Extensions(), out)
				self, _ := cert.IsSelfIssued()
				if self != boolField(out, "is_self_issued") {
					t.Fatalf("case %s: is_self_issued = %v, want %v", id, self, boolField(out, "is_self_issued"))
				}
				der, _ := cert.ToDER()
				if hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER mismatch", id)
				}
				if vw := strField(tc, "verify_with_pem"); vw != "" {
					vp, _ := pem.FromString(vw)
					pub, err := cryptotypes.PublicKeyInfoFromPEM(vp)
					if err != nil {
						t.Fatalf("case %s: verify pubkey: %v", id, err)
					}
					ok, err := cert.Verify(pub, nil)
					if err != nil || ok != boolField(out, "verified") {
						t.Fatalf("case %s: Verify = %v, %v (want %v)", id, ok, err, boolField(out, "verified"))
					}
				}

			case "cert_sign":
				sub, err := x501.NameFromString(strField(tc, "subject"))
				if err != nil {
					t.Fatalf("case %s: subject: %v", id, err)
				}
				iss, err := x501.NameFromString(strField(tc, "issuer"))
				if err != nil {
					t.Fatalf("case %s: issuer: %v", id, err)
				}
				subPEM, _ := pem.FromString(strField(tc, "subject_public_key_pem"))
				subPub, err := cryptotypes.PublicKeyInfoFromPEM(subPEM)
				if err != nil {
					t.Fatalf("case %s: subPub: %v", id, err)
				}
				issPrivPEM, _ := pem.FromString(strField(tc, "issuer_private_key_pem"))
				issPriv, err := cryptotypes.PrivateKeyInfoFromPEM(issPrivPEM)
				if err != nil {
					t.Fatalf("case %s: issPriv: %v", id, err)
				}
				issPubPEM, _ := pem.FromString(strField(tc, "issuer_public_key_pem"))
				issPub, _ := cryptotypes.PublicKeyInfoFromPEM(issPubPEM)
				ser, _ := new(big.Int).SetString(strField(tc, "serial"), 10)
				val := x509.NewValidity(
					parseFixtureTime(t, strField(tc, "not_before")),
					parseFixtureTime(t, strField(tc, "not_after")),
				)
				var exts []x509.Extension
				for _, eh := range strSliceField(tc, "extensions_der_hex") {
					u, err := asn1.FromDERExact(decodeHex(t, eh))
					if err != nil {
						t.Fatalf("case %s: ext DER: %v", id, err)
					}
					seq, _ := u.AsSequence()
					ext, err := x509.ExtensionFromASN1(seq)
					if err != nil {
						t.Fatalf("case %s: ext parse: %v", id, err)
					}
					exts = append(exts, ext)
				}
				algo, err := cryptotypes.SignatureAlgorithm(strField(tc, "algo_oid"))
				if err != nil {
					t.Fatalf("case %s: algo: %v", id, err)
				}
				cert, err := x509.NewTBSCertificate(sub, subPub, iss, val).
					WithSerialNumber(ser).
					WithExtensions(exts...).
					Sign(algo, issPriv, nil)
				if err != nil {
					t.Fatalf("case %s: Sign: %v", id, err)
				}
				der, _ := cert.ToDER()
				if hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: signed DER mismatch:\n got: %x\nwant: %s", id, der, strField(out, "der_hex"))
				}
				p, _ := cert.ToPEM()
				if p.String() != strField(out, "pem") {
					t.Fatalf("case %s: PEM mismatch", id)
				}
				ok, err := cert.Verify(issPub, nil)
				if err != nil || ok != boolField(out, "verified") {
					t.Fatalf("case %s: Verify = %v, %v", id, ok, err)
				}

			case "cert_bundle":
				var certs []*x509.Certificate
				for _, cp := range strSliceField(tc, "certs_pem") {
					p, _ := pem.FromString(cp)
					c, err := x509.CertificateFromPEM(p)
					if err != nil {
						t.Fatalf("case %s: cert parse: %v", id, err)
					}
					certs = append(certs, c)
				}
				bundle := x509.NewCertificateBundle(certs...)
				if bundle.Len() != intField(out, "count") {
					t.Fatalf("case %s: count = %d, want %d", id, bundle.Len(), intField(out, "count"))
				}
				tp, _ := pem.FromString(strField(tc, "target_pem"))
				target, _ := x509.CertificateFromPEM(tp)
				if bundle.Contains(target) != boolField(out, "contains_target") {
					t.Fatalf("case %s: contains mismatch", id)
				}
				matches := bundle.AllBySubjectKeyID(decodeHex(t, strField(tc, "lookup_ski_hex")))
				gotSerials := make([]string, len(matches))
				for i, c := range matches {
					gotSerials[i] = c.TBSCertificate().SerialNumber().String()
				}
				wantSerials := strSliceField(out, "ski_match_serials")
				if strings.Join(gotSerials, ",") != strings.Join(wantSerials, ",") {
					t.Fatalf("case %s: ski matches = %v, want %v", id, gotSerials, wantSerials)
				}

			default:
				t.Fatalf("unhandled x509_cert_ext op %q", op)
			}
		})
	}
}

// TestConformanceX509CSRAndAC verifies all 10 CSR and AttributeCertificate PHP parity fixtures.
func TestConformanceX509CSRAndAC(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "x509_csr_ac.json") {
		id := strField(tc, "id")
		t.Run(id, func(t *testing.T) {
			op := strField(tc, "op")
			out := mapField(tc, "out")
			wantOK := boolField(out, "ok")

			switch op {
			case "csr_decode_verify":
				p, err := pem.FromString(strField(tc, "pem"))
				if err != nil {
					t.Fatalf("case %s: PEM: %v", id, err)
				}
				csr, err := x509.CertificationRequestFromPEM(p)
				if err != nil {
					t.Fatalf("case %s: CSR parse: %v", id, err)
				}
				requested, err := csr.Info().ExtensionRequest()
				if err != nil {
					t.Fatal(err)
				}
				checkFixtureExtensions(t, requested, out)
				if csr.Info().Version() != intField(out, "version") || csr.SignatureAlgorithm().OID() != strField(out, "signature_algo_oid") ||
					hex.EncodeToString(csr.Info().SubjectPublicKeyInfo().KeyIdentifier()) != strField(out, "spki_key_id_hex") {
					t.Fatal("CSR version, signature algorithm or key identifier differs")
				}
				if csr.Info().Subject().String() != strField(out, "subject") {
					t.Fatalf("case %s: subject = %q, want %q", id, csr.Info().Subject().String(), strField(out, "subject"))
				}
				ok, err := csr.Verify(nil)
				if err != nil || ok != boolField(out, "verified") {
					t.Fatalf("case %s: Verify = %v, %v", id, ok, err)
				}
				der, _ := csr.ToDER()
				if hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER mismatch", id)
				}

			case "csr_sign":
				sub, _ := x501.NameFromString(strField(tc, "subject"))
				privPEM, _ := pem.FromString(strField(tc, "private_key_pem"))
				priv, _ := cryptotypes.PrivateKeyInfoFromPEM(privPEM)
				pubPEM, _ := pem.FromString(strField(tc, "public_key_pem"))
				pub, _ := cryptotypes.PublicKeyInfoFromPEM(pubPEM)
				info := x509.NewCertificationRequestInfo(sub, pub)
				if extHexes := strSliceField(tc, "extensions_der_hex"); len(extHexes) > 0 {
					var exts []x509.Extension
					for _, eh := range extHexes {
						u, _ := asn1.FromDERExact(decodeHex(t, eh))
						seq, _ := u.AsSequence()
						ext, err := x509.ExtensionFromASN1(seq)
						if err != nil {
							t.Fatalf("case %s: ext: %v", id, err)
						}
						exts = append(exts, ext)
					}
					var err error
					info, err = info.WithExtensionRequest(x509.NewExtensions(exts...))
					if err != nil {
						t.Fatalf("case %s: WithExtensionRequest: %v", id, err)
					}
				}
				algo, _ := cryptotypes.SignatureAlgorithm(strField(tc, "algo_oid"))
				csr, err := info.Sign(algo, priv, nil)
				if err != nil {
					t.Fatalf("case %s: Sign: %v", id, err)
				}
				der, _ := csr.ToDER()
				if hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: CSR DER mismatch:\n got: %x\nwant: %s", id, der, strField(out, "der_hex"))
				}
				ok, err := csr.Verify(nil)
				if err != nil || ok != boolField(out, "verified") {
					t.Fatalf("case %s: Verify = %v, %v", id, ok, err)
				}

			case "tbs_from_csr":
				p, _ := pem.FromString(strField(tc, "csr_pem"))
				csr, err := x509.CertificationRequestFromPEM(p)
				if err != nil {
					t.Fatalf("case %s: CSR parse: %v", id, err)
				}
				allowed := strSliceField(tc, "allowed_extension_oids")
				now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
				iss, _ := x501.NameFromString("CN=Example CA")
				tbs, err := x509.TBSCertificateFromCSR(csr, iss, x509.NewValidity(now, now.Add(time.Hour)), allowed)
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", id, err)
				}
				gotOIDs := make([]string, 0, tbs.Extensions().Len())
				for _, e := range tbs.Extensions().All() {
					gotOIDs = append(gotOIDs, e.OID())
				}
				wantOIDs := strSliceField(out, "extension_oids")
				if strings.Join(gotOIDs, ",") != strings.Join(wantOIDs, ",") {
					t.Fatalf("case %s: ext OIDs = %v, want %v", id, gotOIDs, wantOIDs)
				}

			case "ac_decode_verify":
				p, _ := pem.FromString(strField(tc, "pem"))
				ac, err := x509.AttributeCertificateFromPEM(p)
				if err != nil {
					t.Fatalf("case %s: AC parse: %v", id, err)
				}
				checkFixtureValidity(t, ac.Info().Validity().NotBefore, ac.Info().Validity().NotAfter, out)
				checkFixtureExtensions(t, ac.Info().Extensions(), out)
				if ac.Info().Version() != intField(out, "version") || ac.SignatureAlgorithm().OID() != strField(out, "signature_algo_oid") {
					t.Fatal("attribute certificate version or signature algorithm differs")
				}
				if ac.Info().SerialNumber().String() != strField(out, "serial") {
					t.Fatalf("case %s: serial mismatch", id)
				}
				der, _ := ac.ToDER()
				if hex.EncodeToString(der) != strField(out, "der_hex") {
					t.Fatalf("case %s: DER mismatch", id)
				}
				issP, _ := pem.FromString(strField(tc, "issuer_cert_pem"))
				issCert, _ := x509.CertificateFromPEM(issP)
				holdP, _ := pem.FromString(strField(tc, "holder_cert_pem"))
				holdCert, _ := x509.CertificateFromPEM(holdP)
				isIss, _ := ac.IsIssuedBy(issCert)
				isHold, _ := ac.IsHeldBy(holdCert)
				ver, err := ac.Verify(issCert.TBSCertificate().SubjectPublicKeyInfo(), nil)
				if err != nil || isIss != boolField(out, "is_issued_by") || isHold != boolField(out, "is_held_by") || ver != boolField(out, "verified") {
					t.Fatalf("case %s: checks = (iss=%v hold=%v ver=%v err=%v)", id, isIss, isHold, ver, err)
				}

			case "ac_validate":
				acP, _ := pem.FromString(strField(tc, "ac_pem"))
				ac, err := x509.AttributeCertificateFromPEM(acP)
				if err != nil {
					t.Fatalf("case %s: AC parse: %v", id, err)
				}
				taP, _ := pem.FromString(strField(tc, "trust_anchor_pem"))
				taCert, _ := x509.CertificateFromPEM(taP)
				holderCerts := parseCertPEMSlice(t, strSliceField(tc, "holder_path_pems"))
				issuerCerts := parseCertPEMSlice(t, strSliceField(tc, "issuer_path_pems"))
				holderPath, _ := x509.NewCertificationPath(holderCerts...)
				issuerPath, _ := x509.NewCertificationPath(issuerCerts...)
				evalTime := parseFixtureTime(t, strField(tc, "eval_time"))

				cfg := x509.ACValidationConfig{
					HolderPath:     holderPath,
					IssuerPath:     issuerPath,
					PathConfig:     x509.DefaultPathValidationConfig().WithDateTime(evalTime.AddDate(-50, 0, 0)).WithTrustAnchor(taCert),
					EvaluationTime: evalTime,
				}
				if aaPEMs := strSliceField(tc, "trusted_aa_pems"); len(aaPEMs) > 0 {
					cfg.TrustedAttributeAuthorities = x509.NewCertificateBundle(parseCertPEMSlice(t, aaPEMs)...)
				}
				if rawTargets, ok := tc["targets"].([]any); ok {
					for _, rt := range rawTargets {
						tm := rt.(map[string]any)
						typ := 0
						if strField(tm, "kind") == "group" {
							typ = 1
						}
						var gn *x509.GeneralName
						switch strField(tm, "gn_type") {
						case "dns":
							gn, _ = x509.NewDNSName(strField(tm, "value"))
						case "uri":
							gn, _ = x509.NewURI(strField(tm, "value"))
						case "rfc822":
							gn, _ = x509.NewRFC822Name(strField(tm, "value"))
						}
						cfg.Targets = append(cfg.Targets, x509.Target{Type: typ, Name: gn})
					}
				}
				err = x509.ValidateAttributeCertificate(ac, cfg, nil)
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected AC validation error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected AC validation error: %v", id, err)
				}

			default:
				t.Fatalf("unhandled x509_csr_ac op %q", op)
			}
		})
	}
}

// TestConformanceX509Path verifies all 19 path building & RFC 5280 validation PHP parity fixtures.
func TestConformanceX509Path(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "x509_path.json") {
		id := strField(tc, "id")
		t.Run(id, func(t *testing.T) {
			op := strField(tc, "op")
			out := mapField(tc, "out")
			wantOK := boolField(out, "ok")

			switch op {
			case "path_build":
				tp, _ := pem.FromString(strField(tc, "target_pem"))
				target, _ := x509.CertificateFromPEM(tp)
				anchors := x509.NewCertificateBundle(parseCertPEMSlice(t, strSliceField(tc, "trust_anchors_pems"))...)
				inters := x509.NewCertificateBundle(parseCertPEMSlice(t, strSliceField(tc, "intermediates_pems"))...)
				paths, err := x509.BuildAllPathsToTarget(target, anchors, inters)
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected build error", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: BuildAllPathsToTarget: %v", id, err)
				}
				if len(paths) != intField(out, "path_count") {
					t.Fatalf("case %s: path_count = %d, want %d", id, len(paths), intField(out, "path_count"))
				}
				shortest, err := x509.BuildCertificationPathToTarget(target, anchors, inters)
				if err != nil {
					t.Fatalf("case %s: BuildCertificationPathToTarget: %v", id, err)
				}
				gotSerials := make([]string, shortest.Len())
				for i, c := range shortest.Certificates() {
					gotSerials[i] = c.TBSCertificate().SerialNumber().String()
				}
				wantSerials := strSliceField(out, "shortest_path_serials")
				if strings.Join(gotSerials, ",") != strings.Join(wantSerials, ",") {
					t.Fatalf("case %s: serials = %v, want %v", id, gotSerials, wantSerials)
				}

			case "path_validate":
				var path *x509.CertificationPath
				var err error
				if chainPEMs := strSliceField(tc, "chain_pems"); len(chainPEMs) > 0 {
					chain := x509.NewCertificateChain(parseCertPEMSlice(t, chainPEMs)...)
					path, err = chain.CertificationPath()
				} else {
					path, err = x509.NewCertificationPath(parseCertPEMSlice(t, strSliceField(tc, "path_pems"))...)
				}
				if err != nil {
					t.Fatalf("case %s: construct path: %v", id, err)
				}
				cfg := x509.DefaultPathValidationConfig()
				if boolField(tc, "hardened") {
					cfg = x509.HardenedPathValidationConfig()
				}
				if dt := strField(tc, "date_time"); dt != "" {
					cfg = cfg.WithDateTime(parseFixtureTime(t, dt))
				}
				if enabled, ok := tc["enforce_anchor"].(bool); ok {
					cfg = cfg.WithTrustAnchorConstraintsEnforced(enabled).WithSubjectEmailAddressesConstrained(boolField(tc, "subject_email")).WithCommonNameHostsConstrained(boolField(tc, "common_name"))
				}
				if ta := strField(tc, "trust_anchor_pem"); ta != "" {
					p, _ := pem.FromString(ta)
					c, _ := x509.CertificateFromPEM(p)
					cfg = cfg.WithTrustAnchor(c)
				}
				if addCrit := strSliceField(tc, "additional_critical_oids"); len(addCrit) > 0 {
					cfg = cfg.WithAdditionalCriticalExtensions(addCrit...)
				}
				if minRSA := intField(tc, "min_rsa_bits"); minRSA > 0 {
					cfg = cfg.WithMinimumRSAKeySize(minRSA)
				}
				if pols := strSliceField(tc, "policy_set"); len(pols) > 0 {
					cfg = cfg.WithPolicySet(pols...)
				}
				if boolField(tc, "policy_mapping_inhibit") {
					cfg = cfg.WithPolicyMappingInhibit(true)
				}
				if boolField(tc, "explicit_policy") {
					cfg = cfg.WithExplicitPolicy(true)
				}
				if boolField(tc, "any_policy_inhibit") {
					cfg = cfg.WithAnyPolicyInhibit(true)
				}
				res, err := path.Validate(cfg, nil)
				if !wantOK {
					if err == nil {
						t.Fatalf("case %s: expected validation error, succeeded", id)
					}
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected validation error: %v", id, err)
				}
				if got := res.Certificate().TBSCertificate().SerialNumber().String(); got != strField(out, "leaf_serial") {
					t.Fatalf("leaf serial = %s, want %s", got, strField(out, "leaf_serial"))
				}
				var policies []string
				for _, policy := range res.Policies() {
					policies = append(policies, policy.OID)
				}
				if want := strSliceField(out, "policies"); !slices.Equal(policies, want) {
					t.Fatalf("policies = %v, want %v", policies, want)
				}
				var anchor []string
				for _, policy := range res.UserConstrainedPolicies() {
					anchor = append(anchor, policy.OID)
				}
				if want := strSliceField(out, "anchor_policies"); !slices.Equal(anchor, want) {
					t.Fatalf("anchor policies = %v, want %v", anchor, want)
				}

			default:
				t.Fatalf("unhandled x509_path op %q", op)
			}
		})
	}
}

func parseCertPEMSlice(t *testing.T, pems []string) []*x509.Certificate {
	t.Helper()
	out := make([]*x509.Certificate, len(pems))
	for i, s := range pems {
		p, err := pem.FromString(s)
		if err != nil {
			t.Fatalf("parse PEM[%d]: %v", i, err)
		}
		c, err := x509.CertificateFromPEM(p)
		if err != nil {
			t.Fatalf("CertificateFromPEM[%d]: %v", i, err)
		}
		out[i] = c
	}
	return out
}

func TestConformanceModern(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "modern.json") {
		t.Run(strField(tc, "id"), func(t *testing.T) {
			raw, err := base64.StdEncoding.DecodeString(strField(tc, "cert_der"))
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.CertificateFromDER(raw)
			if err != nil {
				t.Fatal(err)
			}
			out := mapField(tc, "out")
			switch strField(tc, "op") {
			case "host_match":
				got, err := (x509.HostNameMatcher{}).WithLegacyCommonNameFallback(boolField(tc, "legacy")).Matches(cert, strField(tc, "host"))
				if (err == nil) != boolField(out, "ok") || err == nil && got != boolField(out, "matches") {
					t.Fatalf("match = %t, %v, want %v", got, err, out)
				}
			case "pss_verify":
				path, err := x509.NewCertificationPath(cert)
				if err != nil {
					t.Fatal(err)
				}
				cfg := x509.HardenedPathValidationConfig().WithDateTime(cert.TBSCertificate().Validity().NotBefore.Value())
				if _, err := path.Validate(cfg, nil); err != nil {
					t.Fatal(err)
				}
				got, err := cert.Verify(cert.TBSCertificate().SubjectPublicKeyInfo(), nil)
				if err != nil || !boolField(out, "ok") || got != boolField(out, "verified") {
					t.Fatalf("verify = %t, %v, want %v", got, err, out)
				}
			default:
				t.Fatal("unknown operation")
			}
		})
	}
}

func TestPathCandidatesAndHolder(t *testing.T) {
	for _, tc := range loadFixtureCases(t, "x509_path.json") {
		if strField(tc, "id") != "path-build-3-cert-chain" {
			continue
		}
		target := parseCertPEMSlice(t, []string{strField(tc, "target_pem")})[0]
		root := parseCertPEMSlice(t, strSliceField(tc, "trust_anchors_pems"))[0]
		mid := parseCertPEMSlice(t, strSliceField(tc, "intermediates_pems"))[0]
		paths, err := x509.BuildAllPathsToTarget(target, x509.NewCertificateBundle(root, mid), x509.NewCertificateBundle(mid))
		if err != nil || len(paths) != 2 || paths[0].Len() != 2 || paths[1].Len() != 3 {
			t.Fatalf("paths %d: %v", len(paths), err)
		}
		many := make([]*x509.Certificate, 101)
		for i := range many {
			many[i] = mid
		}
		if _, err := x509.BuildAllPathsToTarget(target, x509.NewCertificateBundle(many...), nil); !errors.Is(err, x509.ErrPathBuilding) {
			t.Fatal("path count")
		}
		id, err := x509.IssuerSerialFromCertificate(target)
		if err != nil {
			t.Fatal(err)
		}
		h := &x509.Holder{BaseCertificateID: id}
		if ok, err := h.Identifies(target); !ok || err != nil {
			t.Fatal("issuer serial")
		}
		dn, _ := x501.NameFromString("CN=Other Test")
		name, _ := x509.NewDirectoryName(dn)
		h.EntityName = x509.NewGeneralNames(name)
		if ok, _ := h.Identifies(target); ok {
			t.Fatal("contradictory entity")
		}
		h.EntityName = nil
		id.IssuerUID = asn1.NewBitString([]byte{1}, 0)
		if ok, _ := h.Identifies(target); ok {
			t.Fatal("issuer UID")
		}
		return
	}
	t.Fatal("missing chain")
}
