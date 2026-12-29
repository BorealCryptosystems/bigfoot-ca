//go:build !nopgx || !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// This helper uses the two real HTTPS authorities and their nosql stores.
// It exercises external X5C admission, unlike the initial JWK issuance.
func testSLHProofX5CSharedSign(t *testing.T, first slhSharedHTTPAuthority,
	second *slhSharedHTTPAuthority, restart func() slhSharedHTTPAuthority,
	client *http.Client, cfg *config.Config, issuerDER []byte,
	issuerKey *slhdsa.PrivateKey, csrPEM []byte, subject, holderName string,
	limits composite.DERLimits,
) {
	t.Helper()
	credential, err := slhdsa.GenerateKey(rand.Reader, slhdsa.Profiles()[0])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	authDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(40),
		Subject:      pkix.Name{CommonName: "external-holder"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuerDER, credential.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := first.a.LoadProvisionerByName(holderName)
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(map[string]any{
		"subject": subject,
		"sans":    []string{subject},
		"csr":     string(csrPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	input := SLHProofV1ClientInput{
		AuthenticationLeafDER: authDER,
		PresentedDER:          [][]byte{authDER},
		Signer:                credential,
		Issuer:                provider.GetID(),
		AuthorityID:           cfg.AuthorityConfig.AuthorityID,
		Operation:             "sign",
		Method:                http.MethodPost,
		Route:                 "x509.sign",
		Parameters:            map[string]string{},
		Request:               request,
		Policy:                cfg.EffectiveSLHProofPolicy(),
		DERLimits:             limits,
	}
	build := func(t *testing.T) []byte {
		t.Helper()
		input.Now = time.Now().UTC()
		body, err := BuildSLHProofV1Envelope(input)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	storeOf := func(t *testing.T, instance slhSharedHTTPAuthority) *db.DB {
		t.Helper()
		store, ok := instance.a.GetDatabase().(*db.DB)
		if !ok {
			t.Fatal("shared authority has no nosql database")
		}
		return store
	}
	snapshot := func(t *testing.T) map[string][sha256.Size]byte {
		t.Helper()
		// The fixture issues fewer than sixteen certificates. Keep the
		// requested aggregate page below nosql's 32 MiB bound.
		rows, err := storeOf(t, first).ListPageContext(context.Background(),
			[]byte("x509_certs"), nil, 16, 1<<20)
		if err != nil || len(rows) == 16 {
			t.Fatal("cannot take bounded certificate snapshot")
		}
		result := make(map[string][sha256.Size]byte, len(rows))
		for _, row := range rows {
			result[string(row.Key)] = sha256.Sum256(row.Value)
		}
		return result
	}
	execute := func(t *testing.T, instance slhSharedHTTPAuthority,
		body []byte, want int, failureClass string,
	) []byte {
		t.Helper()
		// Discard diagnostics from the preceding renewal checks only.
		for len(instance.failureClasses) != 0 {
			<-instance.failureClasses
		}
		response, err := client.Post(instance.server.URL+"/sign",
			SLHProofV1MediaType, bytes.NewReader(body))
		if err != nil {
			t.Fatal("X5C HTTP request failed")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 1<<20 ||
			response.StatusCode != want {
			t.Fatalf("X5C status %d, expected %d; read/close failure: %t/%t",
				response.StatusCode, want, readErr != nil, closeErr != nil)
		}
		if failureClass != "" {
			select {
			case got := <-instance.failureClasses:
				if got != failureClass {
					t.Fatalf("X5C refusal class %q, expected %q", got, failureClass)
				}
			default:
				t.Fatal("missing X5C refusal diagnostic")
			}
		}
		return data
	}
	assertIssued := func(t *testing.T, data []byte, before map[string][sha256.Size]byte) {
		t.Helper()
		var receipt struct {
			CRT string `json:"crt"`
		}
		if err := json.Unmarshal(data, &receipt); err != nil {
			t.Fatal("invalid X5C issuance receipt")
		}
		leaf, rest := pem.Decode([]byte(receipt.CRT))
		if leaf == nil || leaf.Type != "CERTIFICATE" || len(rest) != 0 {
			t.Fatal("missing X5C issued certificate")
		}
		if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
			[][]byte{leaf.Bytes}, composite.ChainOptions{
				Time: time.Now(), Purpose: x509.ExtKeyUsageClientAuth,
				DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}); err != nil {
			t.Fatalf("X5C issued certificate chain: %v", err)
		}
		parsed, err := x509.ParseCertificate(leaf.Bytes)
		if err != nil || parsed.Subject.CommonName != subject {
			t.Fatal("X5C issued certificate subject mismatch")
		}
		for _, instance := range []slhSharedHTTPAuthority{first, *second} {
			stored, err := storeOf(t, instance).GetCertificate(parsed.SerialNumber.String())
			if err != nil || stored == nil || !bytes.Equal(stored.Raw, leaf.Bytes) {
				t.Fatal("X5C issued certificate differs between shared stores")
			}
		}
		after := snapshot(t)
		if len(after) != len(before)+1 {
			t.Fatal("X5C request did not add exactly one certificate")
		}
		for key, hash := range before {
			if after[key] != hash {
				t.Fatal("X5C request changed a previous certificate")
			}
		}
	}
	presented := build(t)
	if !t.Run("presented", func(t *testing.T) {
		before := snapshot(t)
		assertIssued(t, execute(t, first, presented, http.StatusCreated, ""), before)
	}) {
		return
	}
	if err := second.close(); err != nil {
		t.Fatal("cannot close shared authority after X5C sign")
	}
	second.a = nil
	*second = restart()
	if !t.Run("replay_after_restart_no_effect", func(t *testing.T) {
		before := snapshot(t)
		execute(t, *second, presented, http.StatusUnauthorized, "replay")
		if !maps.Equal(before, snapshot(t)) {
			t.Fatal("X5C replay changed the certificate store")
		}
	}) {
		return
	}
	input.PresentedDER = nil
	if !t.Run("fingerprint_on_second_instance", func(t *testing.T) {
		before := snapshot(t)
		assertIssued(t, execute(t, *second, build(t), http.StatusCreated, ""), before)
	}) {
		return
	}
	input.AuthorityID = randomSLHProofV1ID(t)
	t.Run("foreign_authority_no_effect", func(t *testing.T) {
		before := snapshot(t)
		execute(t, *second, build(t), http.StatusUnauthorized, "x5c_invalid")
		if !maps.Equal(before, snapshot(t)) {
			t.Fatal("foreign X5C proof changed the certificate store")
		}
	})
}
