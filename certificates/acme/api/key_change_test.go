package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestParseKeyChangeRequest(t *testing.T) {
	const endpoint = "https://ca.example.test/acme/test/key-change"
	const accountURL = "https://ca.example.test/acme/test/account/account-id"
	algorithms := []string{jose.ES256}
	if mldsa.Supported {
		algorithms = append(algorithms, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87)
	}
	for _, algorithm := range algorithms {
		t.Run(algorithm, func(t *testing.T) {
			makeKey := func() *jose.JSONWebKey {
				var key *jose.JSONWebKey
				var err error
				if algorithm == jose.ES256 {
					key, err = jose.GenerateJWK("EC", "P-256", algorithm, "sig", "", 0)
				} else {
					key, err = jose.GenerateJWK(jose.AKP, algorithm, algorithm, "sig", "", 0)
				}
				if err != nil {
					t.Fatal(err)
				}
				return key
			}
			oldKey, newKey, unrelated := makeKey(), makeKey(), makeKey()
			oldPublic, unrelatedPublic := oldKey.Public(), unrelated.Public()
			build := func(account string, old jose.JSONWebKey, newSigner *jose.JSONWebKey, nonce bool) []byte {
				body, err := json.Marshal(struct {
					Account string          `json:"account"`
					OldKey  jose.JSONWebKey `json:"oldKey"`
				}{Account: account, OldKey: old})
				if err != nil {
					t.Fatal(err)
				}
				public := newSigner.Public()
				options := new(jose.SignerOptions)
				options.WithHeader("jwk", public)
				options.WithHeader("url", endpoint)
				if nonce {
					options.WithHeader("nonce", "unexpected")
				}
				signer, err := jose.NewSigner(jose.SigningKey{
					Algorithm: jose.SignatureAlgorithm(algorithm),
					Key:       newSigner.Key,
				}, options)
				if err != nil {
					t.Fatal(err)
				}
				signed, err := signer.Sign(body)
				if err != nil {
					t.Fatal(err)
				}
				return []byte(signed.FullSerialize())
			}
			valid := build(accountURL, oldPublic, newKey, false)
			got, err := parseKeyChangeRequest(valid, endpoint, accountURL, &oldPublic)
			if err != nil || got == nil || got.Algorithm != algorithm {
				t.Fatalf("valid key change rejected: %v", err)
			}
			for name, data := range map[string][]byte{
				"wrong account": build("https://ca.example.test/other", oldPublic, newKey, false),
				"wrong old key": build(accountURL, unrelatedPublic, newKey, false),
				"inner nonce":   build(accountURL, oldPublic, newKey, true),
				"same key":      build(accountURL, oldPublic, oldKey, false),
			} {
				if _, err := parseKeyChangeRequest(data, endpoint, accountURL, &oldPublic); err == nil {
					t.Fatalf("%s accepted", name)
				}
			}
			if _, err := parseKeyChangeRequest(valid, endpoint+"/wrong", accountURL, &oldPublic); err == nil {
				t.Fatal("inner and outer URLs differed")
			}
			var damaged map[string]string
			if err := json.Unmarshal(valid, &damaged); err != nil {
				t.Fatal(err)
			}
			damaged["signature"] = strings.Repeat("A", len(damaged["signature"]))
			tampered, err := json.Marshal(damaged)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parseKeyChangeRequest(tampered, endpoint, accountURL, &oldPublic); err == nil {
				t.Fatal("tampered inner signature accepted")
			}
		})
	}
}

func TestDecodeUniqueJSONObject(t *testing.T) {
	for _, data := range []string{
		`{"account":"a","account":"b"}`,
		`{"account":"a"} {"account":"b"}`,
		`["account"]`,
	} {
		if _, err := decodeUniqueJSONObject([]byte(data)); err == nil {
			t.Fatalf("ambiguous JSON accepted: %s", data)
		}
	}
}

func TestParseKeyChangeRequestRejectsOversizedJWS(t *testing.T) {
	data := make([]byte, maxKeyChangeJWSBytes+1)
	if _, err := parseKeyChangeRequest(data, "https://ca.example.test/key-change", "account", nil); err == nil ||
		!strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized inner JWS was not refused: %v", err)
	}
}
