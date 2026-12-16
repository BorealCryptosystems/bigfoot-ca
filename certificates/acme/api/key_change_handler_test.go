package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	storage "github.com/smallstep/nosql"
)

// Expose the real store's base interface without its optional rollover method.
type accountDBWithoutRollover struct {
	acme.DB
}

func TestKeyChangeHandlerBBolt(t *testing.T) {
	const endpoint = "https://ca.example.test/acme/test/key-change"
	store, err := storage.New("bbolt", filepath.Join(t.TempDir(), "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close bbolt: %v", err)
		}
	})
	db, err := acmedb.New(store)
	if err != nil {
		t.Fatal(err)
	}
	makeKey := func() *jose.JSONWebKey {
		key, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	oldPrivate, firstPrivate, conflictPrivate := makeKey(), makeKey(), makeKey()
	oldPublic := oldPrivate.Public()
	account := &acme.Account{
		Status:         acme.StatusValid,
		Key:            &oldPublic,
		LocationPrefix: "https://ca.example.test/acme/test/account/",
	}
	if err := db.CreateAccount(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	conflictPublic := conflictPrivate.Public()
	other := &acme.Account{
		Status:         acme.StatusValid,
		Key:            &conflictPublic,
		LocationPrefix: account.LocationPrefix,
	}
	if err := db.CreateAccount(context.Background(), other); err != nil {
		t.Fatal(err)
	}

	request := func(current *jose.JSONWebKey, next *jose.JSONWebKey, base acme.DB) *httptest.ResponseRecorder {
		t.Helper()
		currentPublic := current.Public()
		payload, err := json.Marshal(struct {
			Account string          `json:"account"`
			OldKey  jose.JSONWebKey `json:"oldKey"`
		}{Account: account.GetLocation(), OldKey: currentPublic})
		if err != nil {
			t.Fatal(err)
		}
		innerOptions := new(jose.SignerOptions)
		innerOptions.WithHeader("jwk", next.Public())
		innerOptions.WithHeader("url", endpoint)
		innerSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: next.Key}, innerOptions)
		if err != nil {
			t.Fatal(err)
		}
		inner, err := innerSigner.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		outerOptions := new(jose.SignerOptions)
		outerOptions.WithHeader("kid", account.GetLocation())
		outerOptions.WithHeader("url", endpoint)
		outerSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: current.Key}, outerOptions)
		if err != nil {
			t.Fatal(err)
		}
		outer, err := outerSigner.Sign([]byte(inner.FullSerialize()))
		if err != nil {
			t.Fatal(err)
		}
		parsedOuter, err := jose.ParseJWS(outer.FullSerialize())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseKeyChangeRequest([]byte(inner.FullSerialize()), endpoint,
			parsedOuter.Signatures[0].Protected.KeyID, account.Key); err != nil {
			t.Fatalf("test JWS is invalid: %v", err)
		}
		ctx := acme.NewDatabaseContext(context.Background(), base)
		ctx = acme.NewLinkerContext(ctx, acme.NewLinker("ca.example.test", "/acme"))
		ctx = acme.NewProvisionerContext(ctx, &provisioner.ACME{Name: "test"})
		ctx = context.WithValue(ctx, accContextKey, account)
		ctx = context.WithValue(ctx, jwsContextKey, parsedOuter)
		ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: []byte(inner.FullSerialize())})
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, endpoint, nil).WithContext(ctx)
		KeyChange(recorder, req)
		return recorder
	}
	conflict := request(oldPrivate, conflictPrivate, db)
	if conflict.Code != http.StatusConflict || conflict.Header().Get("Location") != other.GetLocation() {
		t.Fatalf("account-key collision: status=%d location=%q body=%q", conflict.Code, conflict.Header().Get("Location"), conflict.Body.String())
	}
	var conflictProblem acme.Error
	if err := json.Unmarshal(conflict.Body.Bytes(), &conflictProblem); err != nil ||
		conflictProblem.Type != "urn:ietf:params:acme:error:malformed" {
		t.Fatalf("account-key collision problem: %v type=%q", err, conflictProblem.Type)
	}
	if got, err := db.GetAccount(context.Background(), account.ID); err != nil || !got.IsValid() {
		t.Fatalf("collision changed account: %v", err)
	}
	unsupported := request(oldPrivate, firstPrivate, accountDBWithoutRollover{DB: db})
	if unsupported.Code != http.StatusNotImplemented {
		t.Fatalf("database without updater: status=%d", unsupported.Code)
	}
	var unsupportedProblem acme.Error
	if err := json.Unmarshal(unsupported.Body.Bytes(), &unsupportedProblem); err != nil ||
		unsupportedProblem.Type != "urn:ietf:params:acme:error:notImplemented" {
		t.Fatalf("unsupported database problem: %v type=%q", err, unsupportedProblem.Type)
	}
	account.Status = acme.StatusDeactivated
	inactive := request(oldPrivate, firstPrivate, db)
	if inactive.Code != http.StatusUnauthorized {
		t.Fatalf("inactive account: status=%d", inactive.Code)
	}
	account.Status = acme.StatusValid
	success := request(oldPrivate, firstPrivate, db)
	if success.Code != http.StatusOK || success.Header().Get("Location") != account.GetLocation() {
		t.Fatalf("valid key change: status=%d location=%q", success.Code, success.Header().Get("Location"))
	}
	account.Key = &oldPublic
	stale := request(oldPrivate, conflictPrivate, db)
	if stale.Code != http.StatusUnauthorized {
		t.Fatalf("stale account key: status=%d", stale.Code)
	}
}
