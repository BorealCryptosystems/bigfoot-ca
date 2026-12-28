// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	adminnosql "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHProofValidationGateBoundsAndReleases(t *testing.T) {
	gate := &slhProofValidationGate{}
	firstRelease, err := gate.acquire(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if cap(gate.slots) != 1 {
		t.Fatalf("gate capacity=%d, want 1", cap(gate.slots))
	}
	if release, err := gate.acquire(context.Background(), 1); release != nil ||
		!slhProofGateUnavailable(err) {
		t.Fatalf("saturated gate returned release=%v error=%v", release != nil, err)
	}
	other := &slhProofValidationGate{}
	otherRelease, err := other.acquire(context.Background(), 1)
	if err != nil {
		t.Fatalf("another authority was blocked: %v", err)
	}
	otherRelease()
	firstRelease()
	firstRelease()
	secondRelease, err := gate.acquire(context.Background(), 8)
	if err != nil {
		t.Fatalf("released place could not be reused: %v", err)
	}
	if cap(gate.slots) != 1 {
		t.Fatalf("gate capacity changed after initialization: %d", cap(gate.slots))
	}
	secondRelease()
}

func TestSLHProofValidationGateRejectsCancelledContext(t *testing.T) {
	gate := &slhProofValidationGate{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if release, err := gate.acquire(ctx, 1); release != nil ||
		!slhProofGateUnavailable(err) {
		t.Fatalf("cancelled context returned release=%v error=%v", release != nil, err)
	}
	if gate.slots != nil {
		t.Fatal("cancelled request initialized the validation gate")
	}
	release, err := gate.acquire(context.Background(), 0)
	if err != nil || cap(gate.slots) != 1 {
		t.Fatalf("minimum capacity was not applied: release=%v error=%v", release != nil, err)
	}
	release()
	active, stop := context.WithCancel(context.Background())
	activeRelease, err := gate.acquire(active, 1)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	activeRelease()
	availableRelease, err := gate.acquire(context.Background(), 1)
	if err != nil {
		t.Fatalf("cancelled request retained a place: %v", err)
	}
	availableRelease()
}

func slhProofGateUnavailable(err error) bool {
	var status interface{ StatusCode() int }
	return errors.As(err, &status) && status.StatusCode() == http.StatusServiceUnavailable
}

func TestSLHProofValidationGateAppliesToCycleAndX5C(t *testing.T) {
	configuration := &config.Config{
		AuthorityConfig: &config.AuthConfig{
			AuthorityID: slhProofTestAuthorityID(t),
			X509Profile: slhdsa.Profiles()[0].String(),
			SLHProof:    &config.SLHProofOptions{},
		},
		DB: &db.Config{
			Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "proof.db"),
		},
	}
	store, err := db.New(configuration.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	a := &Authority{config: configuration, db: store}
	if err := a.ConfigureSLHProofHTTP(); err != nil {
		t.Fatal(err)
	}
	release, err := a.slhProofValidationGate.acquire(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	input := SLHProofV1RenewRequest{
		Proof: "bad", Request: json.RawMessage(`{}`),
	}
	if _, err := a.authorizeSLHProofV1(context.Background(), input,
		"renew", "x509.renew"); !slhProofGateUnavailable(err) {
		t.Fatalf("renew did not refuse saturation: %v", err)
	}
	if _, err := a.verifySLHProofV1X5C(context.Background(), input,
		"sign", "x509.sign"); !slhProofGateUnavailable(err) {
		t.Fatalf("X5C sign did not refuse saturation: %v", err)
	}
	if _, err := a.RekeySLHWithProofV1(context.Background(), input); !slhProofGateUnavailable(err) {
		t.Fatalf("rekey CSR did not refuse saturation: %v", err)
	}
	if _, err := a.SignWithSLHProofV1(context.Background(), input); !slhProofGateUnavailable(err) {
		t.Fatalf("sign CSR did not refuse saturation: %v", err)
	}
	if _, err := a.AuthorizeSSHSignWithSLHProofV1(context.Background(), input); !slhProofGateUnavailable(err) {
		t.Fatalf("SSHSign CSR did not refuse saturation: %v", err)
	}
	release()
	if _, err := a.authorizeSLHProofV1(context.Background(), input,
		"renew", "x509.renew"); slhProofGateUnavailable(err) {
		t.Fatalf("renew retained the gate after release: %v", err)
	}
}

func TestSLHProofValidationGateProtectsAdminHandle(t *testing.T) {
	authorityID := slhProofTestAuthorityID(t)
	configuration := &config.Config{
		AuthorityConfig: &config.AuthConfig{
			AuthorityID: authorityID,
			X509Profile: slhdsa.Profiles()[0].String(),
			SLHProof:    &config.SLHProofOptions{},
			EnableAdmin: true,
		},
		DB: &db.Config{
			Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "admin-handle.db"),
		},
	}
	opened, err := db.New(configuration.DB)
	if err != nil {
		t.Fatal(err)
	}
	store := opened.(*db.DB)
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	adminDB, err := adminnosql.New(store.DB, authorityID)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{config: configuration, db: store, adminDB: adminDB}
	if err := a.ConfigureSLHProofHTTP(); err != nil {
		t.Fatal(err)
	}
	target := SLHProofV1AdminTarget{
		Method:     http.MethodGet,
		Route:      "admin:get:/admins",
		Parameters: map[string]string{"query": ""},
	}
	record := db.SLHProofHandleRecord{
		AuthorityID:   authorityID,
		LeafThumb:     sha256.Sum256([]byte("absent test certificate")),
		AdminID:       "absent-test-admin",
		Method:        target.Method,
		Route:         target.Route,
		Parameters:    target.Parameters,
		RequestSHA256: sha256.Sum256(nil),
		Expires:       time.Now().Add(2 * time.Minute).Unix(),
	}
	handle, err := store.CreateSLHProofHandle(context.Background(), record)
	if err != nil {
		t.Fatal(err)
	}
	release, err := a.slhProofValidationGate.acquire(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RedeemAdminSLHProofV1Handle(context.Background(),
		handle, target); !slhProofGateUnavailable(err) {
		t.Fatalf("admin handle did not refuse saturation: %v", err)
	}
	if _, err := store.LookupSLHProofHandle(context.Background(), handle,
		configuration.EffectiveSLHProofPolicy().BodyBytes); err != nil {
		t.Fatalf("saturation consumed the admin handle: %v", err)
	}
	release()
	if _, err := a.RedeemAdminSLHProofV1Handle(context.Background(),
		handle, target); err == nil || slhProofGateUnavailable(err) {
		t.Fatalf("released gate did not reach certificate validation: %v", err)
	}
	if _, err := store.LookupSLHProofHandle(context.Background(), handle,
		configuration.EffectiveSLHProofPolicy().BodyBytes); err != nil {
		t.Fatalf("failed certificate validation consumed the handle: %v", err)
	}
}

// A saturated or cancelled validator must refuse before parsing or verifying
// the replacement CSR. Releasing its slot must preserve the malformed-input
// refusal rather than retaining a validation slot.
func TestRoutedSLHRekeyValidationGate(t *testing.T) {
	a := &Authority{config: &config.Config{AuthorityConfig: &config.AuthConfig{}}}
	input := SLHProofV1RenewRequest{Request: json.RawMessage(`{}`)}
	release, err := a.slhProofValidationGate.acquire(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	chain, id, err := a.RenewRoutedSLH(t.Context(), input, true)
	if len(chain) != 0 || id != [16]byte{} || !slhProofGateUnavailable(err) {
		t.Fatalf("saturated rekey parsed the CSR: chain=%d id=%s error=%v", len(chain), id, err)
	}
	release()
	chain, id, err = a.RenewRoutedSLH(t.Context(), input, true)
	var status interface{ StatusCode() int }
	if len(chain) != 0 || id != [16]byte{} || !errors.As(err, &status) || status.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("invalid CSR changed refusal after release: chain=%d id=%s error=%v", len(chain), id, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err = a.RenewRoutedSLH(ctx, input, true); !slhProofGateUnavailable(err) {
		t.Fatalf("cancelled rekey parsed the CSR: %v", err)
	}
	if len(a.slhProofValidationGate.slots) != 0 {
		t.Fatal("rekey retained a validation slot")
	}
}
