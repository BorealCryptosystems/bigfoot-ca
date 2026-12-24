// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/urfave/cli"
)

func testClassicSubjectRekeyUnderSLH(t *testing.T, keyType, curve string,
	keySize int, caURL,
	serviceRootPath, issuerPath, passwordPath, signAudience string,
	authorityID, provisionerID string, issuerDER []byte,
	jwtSigner gojose.Signer, password []byte,
) {
	t.Helper()
	folder := t.TempDir()
	oldKey, err := keyutil.GenerateSigner(keyType, curve, keySize)
	if err != nil {
		t.Fatal(err)
	}
	oldPublic := oldKey.Public()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "mixed-rekey.example.invalid"},
			DNSNames: []string{"mixed-rekey.example.invalid"},
		}, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	claims := jose.Claims{
		ID: "slh-mixed-" + keyType + "-sign", Issuer: "test",
		Subject:   "mixed-rekey.example.invalid",
		Audience:  []string{signAudience},
		IssuedAt:  jose.NewNumericDate(now),
		NotBefore: jose.NewNumericDate(now.Add(-time.Second)),
		Expiry:    jose.NewNumericDate(now.Add(time.Minute)),
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwtSigner.Sign(claimsJSON)
	if err != nil {
		t.Fatal(err)
	}
	ott, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	requestBody, err := json.Marshal(map[string]string{
		"csr": string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: csrDER,
		})),
		"ott": ott,
	})
	if err != nil {
		t.Fatal(err)
	}
	serviceRootPEM, err := os.ReadFile(serviceRootPath)
	if err != nil {
		t.Fatal(err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(serviceRootPEM) {
		t.Fatal("invalid service TLS root")
	}
	client := &http.Client{Timeout: slhOperationTimeout, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: rootPool},
	}}
	response, err := client.Post(caURL+"/sign", "application/json",
		bytes.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if readErr != nil || bytes.Contains(data, []byte(ott)) {
		t.Fatal("mixed sign response could not be safely inspected")
	}
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("mixed sign HTTP %d: %s", response.StatusCode, data)
	}
	var issued api.SignResponse
	if err := json.Unmarshal(data, &issued); err != nil ||
		issued.ServerPEM.Certificate == nil {
		t.Fatalf("mixed sign response invalid: %v", err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32,
		MaxElements: 10000}
	oldCert, err := composite.ParseSLHCertificate(issued.ServerPEM.Raw, limits)
	if err != nil {
		t.Fatal(err)
	}
	oldSPKI, err := x509.MarshalPKIXPublicKey(oldPublic)
	if err != nil || !bytes.Equal(oldSPKI, oldCert.SubjectPublicKeyInfoDER()) {
		t.Fatalf("mixed sign did not preserve Ed25519 subject: %v", err)
	}
	oldCertPath := filepath.Join(folder, "mixed-rekey-old.crt")
	oldKeyPath := filepath.Join(folder, "mixed-rekey-old.key")
	oldBundle := append(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: issued.ServerPEM.Raw,
	}), pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: issuerDER,
	})...)
	if err := os.WriteFile(oldCertPath, oldBundle, 0o600); err != nil {
		t.Fatal(err)
	}
	oldKeyBlock, err := pemutil.Serialize(oldKey, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldKeyPath, pem.EncodeToMemory(oldKeyBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("generated-key", func(t *testing.T) {
		kty := keyType
		if kty == "Ed25519" {
			kty = "OKP"
		}
		testSLHReplacementCLI(t, kty, curve, keySize, caURL, serviceRootPath, issuerPath, passwordPath,
			oldCertPath, oldKeyPath, authorityID, provisionerID, password, issuerDER, false)
	})
	newKey, err := keyutil.GenerateSigner(keyType, curve, keySize)
	if err != nil {
		t.Fatal(err)
	}
	newPublic := newKey.Public()
	if keyType == "EC" {
		newCSR, err := x509.CreateCertificateRequest(rand.Reader,
			&x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "mixed-rekey.example.invalid"},
				DNSNames: []string{"mixed-rekey.example.invalid"},
			}, newKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			name       string
			proofCSR   []byte
			requestCSR []byte
		}{
			{name: "proof-csr-discordant", proofCSR: csrDER, requestCSR: newCSR},
			{name: "csr-signature-invalid", proofCSR: append([]byte(nil), newCSR...),
				requestCSR: append([]byte(nil), newCSR...)},
		} {
			t.Run(test.name, func(t *testing.T) {
				if test.name == "csr-signature-invalid" {
					test.proofCSR[len(test.proofCSR)-1] ^= 1
					test.requestCSR[len(test.requestCSR)-1] ^= 1
				}
				proofRequest, err := json.Marshal(map[string]string{
					"csr": string(pem.EncodeToMemory(&pem.Block{
						Type: "CERTIFICATE REQUEST", Bytes: test.proofCSR,
					})),
				})
				if err != nil {
					t.Fatal(err)
				}
				application, err := json.Marshal(map[string]string{
					"csr": string(pem.EncodeToMemory(&pem.Block{
						Type: "CERTIFICATE REQUEST", Bytes: test.requestCSR,
					})),
				})
				if err != nil {
					t.Fatal(err)
				}
				body, err := api.BuildSLHProofV1Envelope(
					api.SLHProofV1ClientInput{
						AuthenticationLeafDER: issued.ServerPEM.Raw,
						PresentedDER:          [][]byte{issued.ServerPEM.Raw},
						Signer:                oldKey, Issuer: provisionerID,
						AuthorityID: authorityID,
						Operation:   "rekey", Method: http.MethodPost,
						Route: "x509.rekey", Parameters: map[string]string{},
						Request:   proofRequest,
						Policy:    (&config.Config{}).EffectiveSLHProofPolicy(),
						DERLimits: limits, Now: time.Now().UTC(),
					})
				if err != nil {
					t.Fatal(err)
				}
				if test.name == "proof-csr-discordant" {
					var envelope map[string]json.RawMessage
					if err := json.Unmarshal(body, &envelope); err != nil {
						t.Fatal(err)
					}
					envelope["request"] = application
					body, err = json.Marshal(envelope)
					if err != nil {
						t.Fatal(err)
					}
				}
				response, err := client.Post(caURL+"/rekey", api.SLHProofV1MediaType,
					bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				if err := response.Body.Close(); err != nil {
					t.Fatal(err)
				}
				if response.StatusCode < http.StatusBadRequest {
					t.Fatalf("invalid rekey CSR accepted: HTTP %d", response.StatusCode)
				}
			})
		}
	}
	newKeyBlock, err := pemutil.Serialize(newKey, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	providedKeyPath := filepath.Join(folder, "mixed-rekey-provided.key")
	if err := os.WriteFile(providedKeyPath,
		pem.EncodeToMemory(newKeyBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	newCertPath := filepath.Join(folder, "mixed-rekey-new.crt")
	set := flag.NewFlagSet("mixed-rekey", flag.ContinueOnError)
	set.Var(new(cli.StringSlice), "expected-eku", "")
	set.String("password-file", "", "")
	set.String("ca-url", "", "")
	set.String("root", "", "")
	set.String("ca-root", "", "")
	set.String("authority-id", "", "")
	set.String("provisioner-id", "", "")
	set.String("out-cert", "", "")
	set.String("private-key", "", "")
	set.Bool("force", false, "")
	if err := set.Parse([]string{
		"--password-file=" + passwordPath,
		"--ca-url=" + caURL,
		"--root=" + serviceRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + provisionerID,
		"--out-cert=" + newCertPath,
		"--private-key=" + providedKeyPath,
		"--force", oldCertPath, oldKeyPath,
	}); err != nil {
		t.Fatal(err)
	}
	rekeyContext := cli.NewContext(cli.NewApp(), set, nil)
	newSPKI, err := x509.MarshalPKIXPublicKey(newPublic)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSLHResponseSPKI(rekeyContext, oldSPKI, &issued); err != nil {
		t.Fatalf("valid pre-rekey response did not pass client validation: %v", err)
	}
	if err := validateSLHResponseSPKI(rekeyContext, newSPKI, &issued); err == nil {
		t.Fatal("client accepted a certificate with the wrong subject SPKI")
	}
	if err := rekeyCertificateAction(rekeyContext); err != nil {
		t.Fatalf("mixed subject rekey: %v", err)
	}
	newCertPEM, err := os.ReadFile(newCertPath)
	if err != nil {
		t.Fatal(err)
	}
	newCertBlock, _ := pem.Decode(newCertPEM)
	if newCertBlock == nil {
		t.Fatal("mixed rekey wrote no certificate")
	}
	newCert, err := composite.ParseSLHCertificate(newCertBlock.Bytes, limits)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(newSPKI, newCert.SubjectPublicKeyInfoDER()) {
		t.Fatal("mixed rekey did not bind the new subject key")
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
		[][]byte{newCertBlock.Bytes}, composite.ChainOptions{
			Time: time.Now(), Purpose: x509.ExtKeyUsageClientAuth,
			DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
			MaxPolicyWork: 10000, MaxNameWork: 10000,
		}); err != nil {
		t.Fatalf("mixed rekey chain: %v", err)
	}
}
