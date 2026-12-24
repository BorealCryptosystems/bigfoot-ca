// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestPoPRealACMEIssuance(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, profile := range []mlkem.Profile{
			mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024,
		} {
			t.Run(driver+"/"+string(profile), func(t *testing.T) {
				testPoPRealACMEIssuance(t, driver, profile,
					false, false, false, false, false, false)
			})
		}
	}
}

func TestPoPCompositeKEMLifecycle(t *testing.T) {
	for _, profile := range compositekem.Profiles() {
		t.Run(string(profile), func(t *testing.T) {
			if !profile.Available() {
				if poPIssuanceProvisioner(mlkem.Profile(profile)).PoPEnabled() {
					t.Fatal("unavailable profile was advertised")
				}
				t.Log("provider unavailable on this build, checked admission refusal only")
				return
			}
			testPoPRealACMEIssuance(t, "bbolt", mlkem.Profile(profile), false, false, false, false, false, true)
		})
	}
}

func TestPoPRealACMECertificateLifecycle(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, profile := range []mlkem.Profile{
			mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024,
		} {
			t.Run(driver+"/"+string(profile), func(t *testing.T) {
				testPoPRealACMEIssuance(t, driver, profile,
					false, false, false, false, false, true)
			})
		}
	}
}

func TestPoPIdentifierBound(t *testing.T) {
	privateKey, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer privateKey.Destroy()
	publicKey, err := privateKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	identifiers := make([]acme.Identifier, acme.MaxPoPIdentifiers+1)
	for index := 0; index < len(identifiers)-1; index++ {
		identifiers[index] = acme.Identifier{
			Type:  acme.DNS,
			Value: fmt.Sprintf("n%d.example.test", index),
		}
	}
	identifiers[len(identifiers)-1] = acme.Identifier{Type: acme.PoP}
	request := NewOrderRequest{
		Identifiers: identifiers,
		PopKey:      base64.RawURLEncoding.EncodeToString(spki),
	}
	if err := request.Validate(); err == nil {
		t.Fatal("PoP order with too many identifiers was accepted")
	}
	request.Identifiers = append(identifiers[:acme.MaxPoPIdentifiers-1],
		acme.Identifier{Type: acme.PoP})
	if err := request.Validate(); err != nil {
		t.Fatalf("PoP order at identifier limit was refused: %v", err)
	}
}

type cancelAfterPoPCertificateStore struct {
	*acmeNoSQL.DB
	cancel        context.CancelFunc
	canceled      atomic.Bool
	closeGate     func() error
	beforePublish func(*acme.Certificate) error
}

func (s *cancelAfterPoPCertificateStore) PublishPoPCertificate(
	ctx context.Context, accountID, provisionerID, orderID, token string,
	certificate *acme.Certificate,
) (*acme.Order, error) {
	if s.closeGate != nil {
		if err := s.closeGate(); err != nil {
			return nil, err
		}
	}
	if s.beforePublish != nil {
		if err := s.beforePublish(certificate); err != nil {
			return nil, err
		}
	}
	if s.cancel != nil {
		s.cancel()
		s.canceled.Store(true)
	}
	return s.DB.PublishPoPCertificate(ctx, accountID, provisionerID,
		orderID, token, certificate)
}

func TestPoPFinalizeSurvivesRequestCancellation(t *testing.T) {
	testPoPRealACMEIssuance(t, "bbolt", mlkem.MLKEM512, true, false, false, false, false, false)
}

func TestPoPFinalizeRefusesClosedAdmission(t *testing.T) {
	testPoPRealACMEIssuance(t, "bbolt", mlkem.MLKEM512, false, false, true, false, false, false)
}

func TestPoPRecoveryRestoresMissingAuthorityRecord(t *testing.T) {
	testPoPRealACMEIssuance(t, "bbolt", mlkem.MLKEM512,
		false, false, true, false, true, false)
}

func TestPoPFinalizeRefusesDeactivatedAccountAfterCertificateStore(t *testing.T) {
	testPoPRealACMEIssuance(t, "bbolt", mlkem.MLKEM512, false, false, false, true, false, false)
}

func TestPoPHTTPRejectsUnauthorizedTemplateIdentity(t *testing.T) {
	testPoPRealACMEIssuance(t, "bbolt", mlkem.MLKEM512, false, true, false, false, false, false)
}

func testPoPRealACMEIssuance(t *testing.T, driver string, profile mlkem.Profile,
	cancelAfterCertificate, unauthorizedTemplate, closeGateAfterCertificate,
	deactivateAfterCertificate, missingAuthorityRecord, lifecycle bool,
) {
	testPoPRealACMEIssuanceWithHook(t, driver, profile,
		cancelAfterCertificate, unauthorizedTemplate,
		closeGateAfterCertificate, deactivateAfterCertificate,
		missingAuthorityRecord, lifecycle, nil, separateFixtureStores)
}

type popAccountHook func(*testing.T, *http.Client, *jose.JSONWebKey,
	string, string, string, *acmeNoSQL.DB, nosql.DB)

type acmeFixtureStoreMode uint8

const (
	separateFixtureStores acmeFixtureStoreMode = iota
	sharedAuthorityFixtureStore
)

func testPoPRealACMEIssuanceWithHook(t *testing.T, driver string,
	profile mlkem.Profile, cancelAfterCertificate, unauthorizedTemplate,
	closeGateAfterCertificate, deactivateAfterCertificate,
	missingAuthorityRecord, lifecycle bool, hook popAccountHook,
	storeMode acmeFixtureStoreMode,
) {
	dir := os.Getenv("BIGFOOT_TEST_POP_CRASH_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	cfg, err := config.LoadConfiguration("../../ca/testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := filepath.Abs("../../ca/testdata/secrets")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Root = []string{filepath.Join(secrets, "root_ca.crt")}
	cfg.IntermediateCert = filepath.Join(secrets, "intermediate_ca.crt")
	cfg.IntermediateKey = filepath.Join(secrets, "intermediate_ca_key")
	cfg.FederatedRoots = []string{filepath.Join(secrets, "federated_ca.crt")}
	provider := poPIssuanceProvisioner(profile)
	if unauthorizedTemplate {
		provider.Options = &provisioner.Options{X509: &provisioner.X509Options{
			Template: `{"subject":{"commonName":"evil.example"},"dnsNames":["evil.example"],"keyUsage":["keyEncipherment"]}`,
		}}
	}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners,
		provider)
	authConfig := &db.Config{
		Type: driver, DataSource: filepath.Join(dir, "authority.db"),
	}
	sqlStore := driver == "mysql" || driver == "postgresql"
	if sqlStore {
		if storeMode != sharedAuthorityFixtureStore {
			t.Fatal("SQL PoP requires the shared authority store")
		}
		authConfig = sqlPoPTestConfig(t, driver, cfg)
	}
	var acmeOptions []nosql.Option
	if os.Getenv("BIGFOOT_TEST_POP_CRASH_PHASE") != "" && driver != "bbolt" {
		authConfig.BadgerFileLoadingMode = nosql.BadgerFileIO
		acmeOptions = append(acmeOptions,
			nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	}
	authStore, err := db.New(authConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authStore.Shutdown() })
	options := []authority.Option{authority.WithDatabase(authStore)}
	if mixedCrashIssuer(os.Getenv("BIGFOOT_TEST_POP_CRASH_PHASE")) {
		options = append(options, configureMixedPoPIssuer(t, cfg, dir))
	}
	if os.Getenv("BIGFOOT_TEST_POP_CRASH_PHASE") != "" && instrumentCrashSignatures() {
		if err := os.Setenv("BIGFOOT_TEST_POP_STAGE", "activation"); err != nil {
			t.Fatal(err)
		}
	}
	authorityInstance, err := authority.New(cfg, options...)
	if os.Getenv("BIGFOOT_TEST_POP_STAGE") == "activation" {
		if err := os.Setenv("BIGFOOT_TEST_POP_STAGE", "ready"); err != nil {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authorityInstance.CloseForReload)
	var store nosql.DB
	if storeMode == sharedAuthorityFixtureStore {
		owned, ok := authStore.(*db.DB)
		if !ok {
			t.Fatal("authority store has no shared NoSQL wrapper")
		}
		store = owned
	} else {
		store, err = nosql.New(driver, filepath.Join(dir, "acme.db"), acmeOptions...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
	}
	acmeDB, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	if sqlStore {
		service := store.(*db.DB)
		if !service.ACMETransactionalSQL() || !service.SQLSchemaValidationOnly() || !service.ACMEPoPSupported() {
			t.Fatal("PoP fixture requires a validation-only SQL authority connection")
		}
		if err := acmeNoSQL.CheckOrderV3Marker(service); err != nil {
			t.Fatal(err)
		}
		if err := acmeNoSQL.CheckPoPMetadata(service); err != nil {
			t.Fatal(err)
		}
		if err := acmeDB.SetPoPSQLConflictRetries(cfg.ACMEPoP.SQLConflictRetries); err != nil {
			t.Fatal(err)
		}
		release, err := acmeDB.AcquirePoPLease()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
	} else {
		initializeEmptyACMEOrdersV3Test(t, store, acmeDB)
	}
	if err := acmeDB.ConfigurePoP(4, 4, 32<<10); err != nil {
		t.Fatal(err)
	}
	if err := acmeDB.ReconcilePoP(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	base := authority.NewContext(context.Background(), authorityInstance)
	var servingDB acme.DB = acmeDB
	if phase := os.Getenv("BIGFOOT_TEST_POP_CRASH_PHASE"); phase != "" {
		servingDB = &k04CrashDB{
			DB: acmeDB, phase: phase, directory: dir,
		}
	}
	var cancellingDB *cancelAfterPoPCertificateStore
	if cancelAfterCertificate || closeGateAfterCertificate ||
		deactivateAfterCertificate {
		cancellingDB = &cancelAfterPoPCertificateStore{DB: acmeDB}
		servingDB = cancellingDB
		if deactivateAfterCertificate {
			cancellingDB.beforePublish = func(certificate *acme.Certificate) error {
				order, err := acmeDB.GetOrder(context.Background(), certificate.OrderID)
				if err != nil || order.Status != acme.StatusProcessing {
					return fmt.Errorf("signed certificate has no reserved order: %v", err)
				}
				account, err := acmeDB.GetAccount(context.Background(), order.AccountID)
				if err != nil {
					return err
				}
				account.Status = acme.StatusDeactivated
				if err := acmeDB.UpdateAccount(context.Background(), account); err != nil {
					return err
				}
				return nil
			}
		}
		if closeGateAfterCertificate {
			cancellingDB.closeGate = func() error {
				if err := store.Set([]byte("acme_pop_active"), []byte("3"),
					[]byte("corrupt foreign slot")); err != nil {
					return err
				}
				if err := acmeDB.SweepPoPBatch(context.Background(),
					time.Now(), 3, 1); err == nil {
					return fmt.Errorf("corrupt foreign slot did not close PoP admission")
				}
				return nil
			}
			cancellingDB.beforePublish = func(certificate *acme.Certificate) error {
				order, err := acmeDB.GetOrder(context.Background(), certificate.OrderID)
				if err != nil || order.Status != acme.StatusProcessing {
					return fmt.Errorf("signed certificate has no reserved order: %v", err)
				}
				if _, err := acmeDB.PublishPoPCertificate(context.Background(),
					"foreign-account", order.ProvisionerID, order.ID,
					"wrong-token", certificate); err == nil {
					return fmt.Errorf("foreign account completed a closed-gate order")
				}
				if _, err := acmeDB.PublishPoPCertificate(context.Background(),
					order.AccountID, "foreign-provisioner", order.ID,
					"wrong-token", certificate); err == nil {
					return fmt.Errorf("foreign provisioner completed a closed-gate order")
				}
				if _, err := acmeDB.ReservePoPOrder(context.Background(),
					order.AccountID, order.ProvisionerID, order.ID, "wrong-token"); err == nil {
					return fmt.Errorf("closed gate accepted a new reservation")
				}
				if _, err := acmeDB.RefreshPoPOrder(context.Background(),
					order.AccountID, order.ProvisionerID, order.ID); err == nil {
					return fmt.Errorf("closed gate exposed a processing order")
				}
				return nil
			}
		}
	}
	base = acme.NewContext(base, servingDB, acme.NewClient(),
		acme.NewLinker("", "acme"), nil)
	router := chi.NewRouter()
	if cancelAfterCertificate {
		router.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/finalize") {
					next.ServeHTTP(w, r)
					return
				}
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				cancellingDB.cancel = cancel
				next.ServeHTTP(w, r.WithContext(ctx))
			})
		})
	}
	router.Route("/acme", func(r chi.Router) { Route(r) })
	server := httptest.NewUnstartedServer(router)
	server.Config.BaseContext = func(net.Listener) context.Context { return base }
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	endpoint := server.URL + "/acme/pop-acme"
	nonceURL := endpoint + "/new-nonce"
	directoryResponse, err := client.Get(endpoint + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	var directory Directory
	directoryErr := json.NewDecoder(directoryResponse.Body).Decode(&directory)
	directoryResponse.Body.Close()
	if directoryErr != nil || directoryResponse.StatusCode != http.StatusOK ||
		directory.Meta == nil || !directory.Meta.PopSupported {
		t.Fatalf("missing PoP-01 directory capability: %d, %v", directoryResponse.StatusCode, directoryErr)
	}
	accountKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	accountResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, "", endpoint+"/new-account",
		[]byte(`{"termsOfServiceAgreed":true}`), "")
	accountLocation := accountResponse.Header.Get("Location")
	_, _ = io.Copy(io.Discard, accountResponse.Body)
	accountResponse.Body.Close()
	if accountResponse.StatusCode != http.StatusCreated || accountLocation == "" {
		t.Fatalf("account creation: %d, %q",
			accountResponse.StatusCode, accountLocation)
	}
	if hook != nil {
		hook(t, client, accountKey, nonceURL, accountLocation,
			endpoint, acmeDB, store)
	}
	privateKey, err := mlkem.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(privateKey.Destroy)
	publicKey, err := privateKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	orderPayload, err := json.Marshal(NewOrderRequest{
		Identifiers: []acme.Identifier{
			{Type: acme.IP, Value: "127.0.0.1"},
			{Type: acme.PoP, Value: ""},
		},
		PopKey: base64.RawURLEncoding.EncodeToString(spki),
	})
	if err != nil {
		t.Fatal(err)
	}
	ambiguous := []byte(fmt.Sprintf(`{"identifiers":[{"type":"ip","value":"127.0.0.1"},{"type":"pop","value":""}],"popKey":%q,"popKey":%q}`,
		base64.RawURLEncoding.EncodeToString(spki),
		base64.RawURLEncoding.EncodeToString(spki)))
	ambiguousResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, endpoint+"/new-order", ambiguous, "")
	_, _ = io.Copy(io.Discard, ambiguousResponse.Body)
	ambiguousResponse.Body.Close()
	if ambiguousResponse.StatusCode < http.StatusBadRequest {
		t.Fatal("ambiguous PoP newOrder JSON was accepted")
	}
	if profile == mlkem.MLKEM512 && driver == "bbolt" && os.Getenv("BIGFOOT_TEST_POP_CRASH_PHASE") == "" {
		checkPoPAdmissionErrors(t, client, accountKey, nonceURL, accountLocation, endpoint)
	}
	badOrderResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, endpoint+"/new-order",
		orderPayload, "")
	var badOrder acme.Order
	badDecodeErr := json.NewDecoder(badOrderResponse.Body).Decode(&badOrder)
	badOrderResponse.Body.Close()
	if badOrderResponse.StatusCode != http.StatusCreated ||
		badDecodeErr != nil {
		t.Fatalf("negative order setup: %d, %v",
			badOrderResponse.StatusCode, badDecodeErr)
	}
	var badChallenge *acme.Challenge
	for _, authorizationURL := range badOrder.AuthorizationURLs {
		response := signedMTCRequest(t, client, accountKey,
			nonceURL, accountLocation, authorizationURL, nil, "")
		var authorization acme.Authorization
		decodeErr := json.NewDecoder(response.Body).Decode(&authorization)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || decodeErr != nil {
			t.Fatalf("negative authorization setup: %d, %v",
				response.StatusCode, decodeErr)
		}
		for _, challenge := range authorization.Challenges {
			if challenge.Type == acme.POP01 {
				badChallenge = challenge
			}
		}
	}
	if badChallenge == nil {
		t.Fatal("negative order has no PoP challenge")
	}
	badProofPayload, err := json.Marshal(map[string]string{
		"proof": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	badProofResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, badChallenge.URL,
		badProofPayload, "")
	var badProofResult acme.Challenge
	badProofDecodeErr := json.NewDecoder(badProofResponse.Body).Decode(
		&badProofResult)
	badProofResponse.Body.Close()
	if badProofResponse.StatusCode != http.StatusOK ||
		badProofDecodeErr != nil || badProofResult.Status != acme.StatusInvalid ||
		badProofResult.Error == nil || badProofResult.Error.Type != "urn:ietf:params:acme:error:badPoP" {
		t.Fatalf("invalid proof not rejected: %d, %v, %s",
			badProofResponse.StatusCode, badProofDecodeErr,
			badProofResult.Status)
	}
	replayed := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, badChallenge.URL,
		badProofPayload, "")
	_, _ = io.Copy(io.Discard, replayed.Body)
	replayed.Body.Close()
	if replayed.StatusCode < http.StatusBadRequest {
		t.Fatal("consumed PoP challenge accepted a replay")
	}
	orderResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, endpoint+"/new-order",
		orderPayload, "")
	var order acme.Order
	orderBody, readErr := io.ReadAll(orderResponse.Body)
	if readErr != nil {
		t.Fatal(readErr)
	}
	orderDecodeErr := json.Unmarshal(orderBody, &order)
	orderResponse.Body.Close()
	if orderResponse.StatusCode != http.StatusCreated ||
		orderDecodeErr != nil || order.ID == "" ||
		len(order.AuthorizationURLs) != 2 {
		t.Fatalf("PoP order creation: %d, %+v, %v, %s",
			orderResponse.StatusCode, order, orderDecodeErr, orderBody)
	}
	if order.PopKey != base64.RawURLEncoding.EncodeToString(spki) {
		t.Fatal("order lost the canonical PoP key")
	}
	premature := signedMTCRequest(t, client, accountKey, nonceURL, accountLocation, order.FinalizeURL, []byte("{}"), "")
	var prematureProblem acme.Error
	prematureErr := json.NewDecoder(premature.Body).Decode(&prematureProblem)
	premature.Body.Close()
	if premature.StatusCode != http.StatusForbidden || prematureErr != nil || prematureProblem.Type != "urn:ietf:params:acme:error:orderNotReady" {
		t.Fatalf("premature finalization: %d %s %v", premature.StatusCode, prematureProblem.Type, prematureErr)
	}
	var proofChallenge, nameChallenge *acme.Challenge
	for _, authorizationURL := range order.AuthorizationURLs {
		response := signedMTCRequest(t, client, accountKey,
			nonceURL, accountLocation, authorizationURL, nil, "")
		var authorization acme.Authorization
		decodeErr := json.NewDecoder(response.Body).Decode(&authorization)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || decodeErr != nil {
			t.Fatalf("authorization: %d, %v",
				response.StatusCode, decodeErr)
		}
		for _, challenge := range authorization.Challenges {
			if challenge.Type == acme.POP01 {
				proofChallenge = challenge
			}
			if challenge.Type == acme.HTTP01 {
				nameChallenge = challenge
			}
		}
	}
	if proofChallenge == nil || nameChallenge == nil {
		t.Fatal("PoP or HTTP-01 challenge missing")
	}
	otherKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	otherAccountResponse := signedMTCRequest(t, client, otherKey,
		nonceURL, "", endpoint+"/new-account",
		[]byte(`{"termsOfServiceAgreed":true}`), "")
	otherAccountLocation := otherAccountResponse.Header.Get("Location")
	_, _ = io.Copy(io.Discard, otherAccountResponse.Body)
	otherAccountResponse.Body.Close()
	if otherAccountResponse.StatusCode != http.StatusCreated ||
		otherAccountLocation == "" {
		t.Fatal("second ACME account creation failed")
	}
	foreignProof := signedMTCRequest(t, client, otherKey,
		nonceURL, otherAccountLocation, proofChallenge.URL,
		[]byte(`{"proof":"unauthorized"}`), "")
	_, _ = io.Copy(io.Discard, foreignProof.Body)
	foreignProof.Body.Close()
	if foreignProof.StatusCode < http.StatusBadRequest {
		t.Fatal("another account accessed the PoP proof challenge")
	}
	for _, invalid := range []string{`{}`, `{"proof":"AQ"}`, `{"proof":"AQ","proof":"AQ"}`} {
		malformed := signedMTCRequest(t, client, accountKey, nonceURL, accountLocation, proofChallenge.URL, []byte(invalid), "")
		var problem acme.Error
		decodeErr := json.NewDecoder(malformed.Body).Decode(&problem)
		malformed.Body.Close()
		if decodeErr != nil || malformed.StatusCode != http.StatusBadRequest || problem.Type != "urn:ietf:params:acme:error:malformed" {
			t.Fatalf("malformed proof response: %d %s %v", malformed.StatusCode, problem.Type, decodeErr)
		}
	}
	proofCiphertext, err := base64.RawURLEncoding.Strict().DecodeString(
		proofChallenge.ChallengeCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := popkem.ClientProof(privateKey, proofCiphertext,
		orderPayload)
	if err != nil {
		t.Fatal(err)
	}
	proofPayload, err := json.Marshal(map[string]string{
		"proof":     base64.RawURLEncoding.EncodeToString(proof),
		"extension": "ignored",
	})
	clear(proof)
	if err != nil {
		t.Fatal(err)
	}
	proofResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, proofChallenge.URL,
		proofPayload, "")
	var proofResult acme.Challenge
	proofDecodeErr := json.NewDecoder(proofResponse.Body).Decode(&proofResult)
	proofResponse.Body.Close()
	if proofResponse.StatusCode != http.StatusOK ||
		proofDecodeErr != nil || proofResult.Status != acme.StatusValid {
		t.Fatalf("PoP challenge: %d, %+v, %v",
			proofResponse.StatusCode, proofResult, proofDecodeErr)
	}
	var responseMu sync.Mutex
	keyAuthorization := ""
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		responseMu.Lock()
		defer responseMu.Unlock()
		_, _ = io.WriteString(w, keyAuthorization)
	}))
	t.Cleanup(responder.Close)
	address := strings.TrimPrefix(responder.URL, "http://")
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	acme.InsecurePortHTTP01, err = strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { acme.InsecurePortHTTP01 = 0 })
	accountPublic := accountKey.Public()
	keyAuthorization, err = acme.KeyAuthorization(nameChallenge.Token,
		&accountPublic)
	if err != nil {
		t.Fatal(err)
	}
	nameResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, nameChallenge.URL, []byte(`{}`), "")
	var nameResult acme.Challenge
	nameDecodeErr := json.NewDecoder(nameResponse.Body).Decode(&nameResult)
	nameResponse.Body.Close()
	if nameResponse.StatusCode != http.StatusOK ||
		nameDecodeErr != nil || nameResult.Status != acme.StatusValid {
		t.Fatalf("name challenge: %d, %+v, %v",
			nameResponse.StatusCode, nameResult, nameDecodeErr)
	}
	orderURL := fmt.Sprintf("%s/order/%s", endpoint, order.ID)
	statusResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, orderURL, nil, "")
	var ready acme.Order
	statusDecodeErr := json.NewDecoder(statusResponse.Body).Decode(&ready)
	statusResponse.Body.Close()
	if statusResponse.StatusCode != http.StatusOK ||
		statusDecodeErr != nil || ready.Status != acme.StatusReady {
		t.Fatalf("PoP order readiness: %d, %+v, %v",
			statusResponse.StatusCode, ready, statusDecodeErr)
	}
	for _, malformed := range []string{`{"pop":true}`, `{"csr":"AA"}`, `{"x":1,"x":2}`, "null", "", "{} []"} {
		rejected := signedMTCRequest(t, client, accountKey, nonceURL, accountLocation, order.FinalizeURL, []byte(malformed), "")
		var problem acme.Error
		decodeErr := json.NewDecoder(rejected.Body).Decode(&problem)
		rejected.Body.Close()
		if rejected.StatusCode != http.StatusBadRequest || decodeErr != nil ||
			problem.Type != "urn:ietf:params:acme:error:malformed" {
			t.Fatalf("PoP finalization %q was not malformed: %d %s %v", malformed, rejected.StatusCode, problem.Type, decodeErr)
		}
		current, err := acmeDB.GetOrder(context.Background(), order.ID)
		if err != nil || current.Status != acme.StatusReady || current.CertificateID != "" {
			t.Fatalf("malformed finalize changed the order: %v", err)
		}
	}
	finalizeResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, accountLocation, order.FinalizeURL,
		[]byte(` { } `), "")
	var finished acme.Order
	finalizeBody, readErr := io.ReadAll(finalizeResponse.Body)
	if readErr != nil {
		t.Fatal(readErr)
	}
	finalizeDecodeErr := json.Unmarshal(finalizeBody, &finished)
	finalizeResponse.Body.Close()
	if unauthorizedTemplate {
		if finalizeResponse.StatusCode < http.StatusBadRequest {
			t.Fatalf("unauthorized template issued a certificate: %d, %s",
				finalizeResponse.StatusCode, finalizeBody)
		}
		persisted, err := acmeDB.GetOrder(context.Background(), order.ID)
		if err != nil || persisted.CertificateID != "" ||
			persisted.Status != acme.StatusReady {
			t.Fatalf("unauthorized template crossed the reservation boundary: %v", err)
		}
		return
	}
	if deactivateAfterCertificate {
		if finalizeResponse.StatusCode < http.StatusBadRequest {
			t.Fatalf("deactivated account finalized a certificate: %d, %s",
				finalizeResponse.StatusCode, finalizeBody)
		}
		persisted, err := acmeDB.GetOrder(context.Background(), order.ID)
		if err != nil || persisted.Status != acme.StatusInvalid || persisted.CertificateID != "" {
			t.Fatalf("deactivated account retained a nonterminal order: %v", err)
		}
		response := signedMTCRequest(t, client, accountKey,
			nonceURL, accountLocation, orderURL, nil, "")
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("deactivated account request status = %d, want 401",
				response.StatusCode)
		}
		return
	}
	if closeGateAfterCertificate {
		if finalizeResponse.StatusCode < http.StatusBadRequest {
			t.Fatalf("closed PoP gate published a certificate: %d, %s",
				finalizeResponse.StatusCode, finalizeBody)
		}
		persisted, err := acmeDB.GetOrder(context.Background(), order.ID)
		if err != nil || persisted.Status == acme.StatusValid ||
			persisted.CertificateID != "" {
			t.Fatalf("closed gate published a signed order: %v", err)
		}
		if err := store.Del([]byte("acme_pop_active"), []byte("3")); err != nil {
			t.Fatal(err)
		}
		if missingAuthorityRecord {
			trace, err := store.Get([]byte("acme_pop_trace"), []byte(order.ID))
			if err != nil {
				t.Fatal(err)
			}
			var record struct {
				Serial string `json:"serial"`
			}
			if err := json.Unmarshal(trace, &record); err != nil ||
				record.Serial == "" {
				t.Fatalf("signed trace has no serial: %v", err)
			}
			authorityBackend, ok := authStore.(nosql.DB)
			if !ok {
				t.Fatal("authority database has no local storage")
			}
			if err := authorityBackend.Del([]byte("x509_certs"),
				[]byte(record.Serial)); err != nil {
				t.Fatal(err)
			}
			if err := authorityBackend.Del([]byte("x509_certs_data"),
				[]byte(record.Serial)); err != nil {
				t.Fatal(err)
			}
		}
		if err := acmeDB.ReconcilePoP(context.Background(), time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := acmeDB.RecoverSignedPoPBatch(context.Background(),
			time.Now(), 0, 4, authorityInstance.ConfirmKEMPoPStored); err != nil {
			t.Fatal(err)
		}
		recovered, err := acmeDB.GetOrder(context.Background(), order.ID)
		if err != nil || recovered.Status != acme.StatusValid ||
			recovered.CertificateID == "" {
			t.Fatalf("signed DER was not recovered exactly once: %v", err)
		}
		if err := acmeDB.RecoverSignedPoPBatch(context.Background(),
			time.Now(), 0, 4, authorityInstance.ConfirmKEMPoPStored); err != nil {
			t.Fatalf("completed recovery was not idempotent: %v", err)
		}
		return
	}
	if finalizeResponse.StatusCode != http.StatusOK ||
		finalizeDecodeErr != nil || finished.Status != acme.StatusValid ||
		finished.CertificateURL == "" || finished.PopKey != order.PopKey {
		t.Fatalf("PoP finalize: %d, %+v, %v, %s",
			finalizeResponse.StatusCode, finished, finalizeDecodeErr,
			finalizeBody)
	}
	persistedOrder, err := acmeDB.GetOrder(context.Background(), order.ID)
	if err != nil || persistedOrder.Status != acme.StatusValid ||
		persistedOrder.CertificateID == "" {
		t.Fatalf("issued order is not durable: %v", err)
	}
	storedCertificate, err := acmeDB.GetCertificate(context.Background(),
		persistedOrder.CertificateID)
	if err != nil || storedCertificate.Leaf == nil ||
		storedCertificate.AccountID != persistedOrder.AccountID {
		t.Fatalf("ACME certificate is not durable: %v", err)
	}
	response := signedMTCRequest(t, client, accountKey, nonceURL,
		accountLocation, finished.CertificateURL, nil,
		"application/pem-certificate-chain")
	bundle, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || readErr != nil {
		t.Fatalf("issued certificate retrieval: %d, %v",
			response.StatusCode, readErr)
	}
	var chain []*x509.Certificate
	for len(bundle) > 0 {
		block, rest := pem.Decode(bundle)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatal("issued certificate bundle contains invalid PEM")
		}
		certificate, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		chain = append(chain, certificate)
		bundle = rest
	}
	if len(chain) < 2 || !bytes.Equal(chain[0].Raw,
		storedCertificate.Leaf.Raw) ||
		!bytes.Equal(chain[0].RawSubjectPublicKeyInfo, spki) ||
		chain[0].KeyUsage != x509.KeyUsageKeyEncipherment {
		t.Fatal("issued ML-KEM leaf differs from the order, store or RFC 9935 profile")
	}
	issuedKey, err := mlkem.ParseSPKI(chain[0].RawSubjectPublicKeyInfo)
	if err != nil || issuedKey.Profile() != profile {
		t.Fatalf("issued ML-KEM profile: %v", err)
	}
	storedByAuthority, err := authStore.GetCertificate(chain[0].SerialNumber.String())
	if err != nil || storedByAuthority == nil ||
		!bytes.Equal(storedByAuthority.Raw, chain[0].Raw) {
		t.Fatalf("authority certificate is missing or differs: %v", err)
	}
	roots := x509.NewCertPool()
	rootPEM, err := os.ReadFile(cfg.Root[0])
	if err != nil || !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatalf("test CA root is unavailable: %v", err)
	}
	intermediates := x509.NewCertPool()
	for _, issuer := range chain[1:] {
		intermediates.AddCert(issuer)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates,
	}); err != nil {
		t.Fatalf("issued ML-KEM chain is invalid: %v", err)
	}
	if cancelAfterCertificate {
		if !cancellingDB.canceled.Load() {
			t.Fatal("finalize request was not canceled after certificate storage")
		}
		persisted, err := acmeDB.GetOrder(context.Background(), order.ID)
		if err != nil || persisted.Status != acme.StatusValid ||
			persisted.CertificateID == "" {
			t.Fatalf("cancelled request left issued order incomplete: %v", err)
		}
	}
	if lifecycle {
		replay := signedMTCRequest(t, client, accountKey, nonceURL, accountLocation, order.FinalizeURL, []byte("{}"), "")
		var original acme.Order
		decodeErr := json.NewDecoder(replay.Body).Decode(&original)
		replay.Body.Close()
		if decodeErr != nil || replay.StatusCode != http.StatusOK || original.Status != acme.StatusValid || original.CertificateURL != finished.CertificateURL {
			t.Fatalf("repeat finalization returned another result: %d, %v", replay.StatusCode, decodeErr)
		}
		testPoPCertificateLifecycle(t, client, accountKey, nonceURL,
			accountLocation, endpoint, order.ID, chain[0], privateKey,
			profile, authStore, acmeDB, func(value string) {
				responseMu.Lock()
				keyAuthorization = value
				responseMu.Unlock()
			}, otherKey, otherAccountLocation)
	}
}

func checkPoPAdmissionErrors(t *testing.T, client *http.Client, account *jose.JSONWebKey, nonce, kid, endpoint string) {
	t.Helper()
	for _, extra := range []string{`"pop":true`, `"kemEnrollment":"rfc9883"`, `"kemMethod":"cmp"`, `"popKey":null`, `"popKey":""`} {
		payload := []byte(`{"identifiers":[{"type":"dns","value":"example.test"}],` + extra + `}`)
		response := signedMTCRequest(t, client, account, nonce, kid, endpoint+"/new-order", payload, "")
		var problem acme.Error
		err := json.NewDecoder(response.Body).Decode(&problem)
		response.Body.Close()
		code := "malformed"
		if strings.HasPrefix(extra, `"popKey"`) {
			code = "badPopKey"
		}
		if err != nil || response.StatusCode != http.StatusBadRequest || response.Header.Get("Location") != "" || problem.Type != "urn:ietf:params:acme:error:"+code {
			t.Fatalf("unsupported enrollment selector: %d %s %v", response.StatusCode, problem.Type, err)
		}
	}
	disallowed, err := mlkem.Generate(mlkem.MLKEM768)
	if err != nil {
		t.Fatal(err)
	}
	defer disallowed.Destroy()
	public, err := disallowed.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(public)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ key, code string }{
		{"AA", "badPopKey"},
		{base64.RawURLEncoding.EncodeToString(spki), "popKeyRejectedByPolicy"},
	} {
		raw, err := json.Marshal(NewOrderRequest{
			Identifiers: []acme.Identifier{{Type: acme.IP, Value: "127.0.0.1"}, {Type: acme.PoP}},
			PopKey:      tc.key,
		})
		if err != nil {
			t.Fatal(err)
		}
		resp := signedMTCRequest(t, client, account, nonce, kid, endpoint+"/new-order", raw, "")
		var problem acme.Error
		decodeErr := json.NewDecoder(resp.Body).Decode(&problem)
		resp.Body.Close()
		if resp.StatusCode < 400 || decodeErr != nil || problem.Type != "urn:ietf:params:acme:error:"+tc.code || resp.Header.Get("Location") != "" {
			t.Fatalf("invalid PoP admission %s: %d %s %v", tc.code, resp.StatusCode, problem.Type, decodeErr)
		}
	}
}

func poPIssuanceProvisioner(profile mlkem.Profile) *provisioner.ACME {
	return &provisioner.ACME{
		Name: "pop-acme", Type: "ACME",
		KEMEnrollment: &provisioner.KEMEnrollment{
			AllowedMethods:            []string{"acme-pop-01"},
			DefaultMethod:             "acme-pop-01",
			RequireCryptographicProof: true,
		},
		KEMPolicy: &provisioner.KEMPolicy{AllowedProfiles: []string{string(profile)}},
	}
}
