// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/smallstep/nosql"
)

type completionGuard struct{ store *guard.Store }

// The issuer still selects the MTC role, but exposes no revocation capability.
type orderOnlyMTCIssuer struct{ acme.MTCOrderIssuer }

func (g completionGuard) Reserve(_ context.Context, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
) (guard.Reservation, error) {
	return g.store.Reserve(id, candidate, proof)
}

func (g completionGuard) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return g.store.Lookup(id)
}

func (g completionGuard) Latest(context.Context) (guard.Reservation, bool, error) {
	return g.store.Latest()
}

func (g completionGuard) Confirm(_ context.Context, id [32]byte) error {
	return g.store.Confirm(id)
}

type completionMirror struct{ replica *mirror.Replica }

func (m completionMirror) State(context.Context) (checkpoint.State, error) {
	return m.replica.State()
}

func (m completionMirror) Apply(_ context.Context, candidate checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, signature cosign.Signature,
) (cosign.Signature, error) {
	return m.replica.Apply(candidate, records, proof, signature)
}

func (m completionMirror) LatestSignature(context.Context) (checkpoint.State,
	cosign.Signature, bool, error,
) {
	return m.replica.LatestSignature()
}

func (m completionMirror) SignSubtree(_ context.Context, state checkpoint.State,
	signature cosign.Signature, start, end uint64, hash merkle.Hash,
	proof []merkle.Hash,
) (cosign.Signature, error) {
	return m.replica.SignSubtree(state, signature, start, end, hash, proof)
}

func TestMTCCompletionServiceReconcilesSubmittedOrder(t *testing.T) {
	dir := t.TempDir()
	caID, mirrorID := []byte{1}, []byte{2}
	origin, err := certificate.LogOrigin(caID, 1)
	if err != nil {
		t.Fatal(err)
	}
	caName, err := certificate.Name(caID)
	if err != nil {
		t.Fatal(err)
	}
	mirrorName, err := certificate.Name(mirrorID)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner(mirrorName, mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := ledger.Open(filepath.Join(dir, "log.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guardStore.Close() })
	view, err := cosign.OpenView(filepath.Join(dir, "view.db"), origin,
		caSigner, completionGuard{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = view.Close() })
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replica.Close() })
	engine, err := issuer.New(journal, view, completionMirror{replica},
		certificate.Trust{
			Mode: certificate.TrustDirectKey,
			CAID: caID, MirrorID: mirrorID, LogNumber: 1,
			CAPublic: caSigner.Public(), MirrorPublic: mirrorSigner.Public(),
			Revocation: certificate.RevocationByPolicyNotRequired,
			Limits: certificate.Limits{
				MaxCSRBytes: 256 << 10, MaxCertificateBytes: 256 << 10,
				MaxProofBytes: 64 << 10, MaxCosignatures: 4,
				MaxExtensions: 8, MaxExtensionBytes: 4096,
				MaxASN1Depth: 32, MaxASN1Elements: 10000,
			},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkpointWorker, err := worker.New(journal, view,
		completionGuard{guardStore}, completionMirror{replica},
		caSigner.Public(), mirrorSigner.Public(), 2)
	if err != nil {
		t.Fatal(err)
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
	cfg.AuthorityConfig.Provisioners = provisioner.List{
		&provisioner.ACME{Name: "mtc-acme", Type: "ACME"},
	}
	authStore, err := db.New(&db.Config{
		Type: "bbolt", DataSource: filepath.Join(dir, "authority.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authStore.Shutdown() })
	a, err := authority.New(cfg, authority.WithDatabase(authStore),
		authority.WithMTCRole())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.CloseForReload)
	provider, err := a.LoadProvisionerByName("mtc-acme")
	if err != nil {
		t.Fatal(err)
	}
	store, err := nosql.New("bbolt", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	roleTable := []byte("test_authority_role")
	if err := store.CreateTable(roleTable); err != nil {
		t.Fatal(err)
	}
	if err := db.InitializeEmptyOrdersV3(context.Background(),
		acmeNoSQL.OrderV3Limits{}, roleTable, []byte("role"),
		[]byte("mtc")); err != nil {
		t.Fatal(err)
	}
	if err := db.SetMTCLifecycleReplayLimit(64); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	accountPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	accountPublic := accountPrivate.Public()
	account := &acme.Account{
		Key: &accountPublic, Status: acme.StatusValid,
		ProvisionerID: provider.GetID(), ProvisionerName: provider.GetName(),
	}
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{"example.test"}}, private)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	createValidAuthorization := func(expiresAt time.Time) string {
		identifier := acme.Identifier{Type: acme.DNS, Value: "example.test"}
		authorization := &acme.Authorization{
			AccountID: account.ID, Identifier: identifier,
			Status: acme.StatusValid, ExpiresAt: expiresAt,
		}
		if err := db.CreateAuthorization(ctx, authorization); err != nil {
			t.Fatal(err)
		}
		return authorization.ID
	}
	createReadyOrder := func(expiresAt time.Time) *acme.Order {
		identifier := acme.Identifier{Type: acme.DNS, Value: "example.test"}
		order := &acme.Order{
			AccountID: account.ID, ProvisionerID: provider.GetID(),
			Status: acme.StatusReady, ExpiresAt: expiresAt,
			Identifiers:      []acme.Identifier{identifier},
			AuthorizationIDs: []string{createValidAuthorization(expiresAt)},
		}
		if err := db.CreateOrder(ctx, order); err != nil {
			t.Fatal(err)
		}
		return order
	}
	order := createReadyOrder(time.Now().Add(time.Hour))
	binding := acme.MTCOrderBinding{
		RequestID: sha256.Sum256([]byte("request")),
		CSRHash:   sha256.Sum256(csr.Raw),
	}
	if _, err := db.ReserveMTCOrder(ctx, order.ID,
		account.ID, provider.GetID(), binding); err != nil {
		t.Fatal(err)
	}
	ref := ledger.ACMEOrderRef{
		RequestID: binding.RequestID, CSRHash: binding.CSRHash,
		OrderID: order.ID, AccountID: order.AccountID,
		ProvisionerID: order.ProvisionerID,
	}
	if err := engine.BindACMEOrder(ref, 2); err != nil {
		t.Fatal(err)
	}
	service, err := acme.NewMTCCompletionService(db,
		a, engine, 1)
	if err != nil {
		t.Fatal(err)
	}
	if examined, err := service.Step(ctx); err != nil || examined != 1 {
		t.Fatalf("unsubmitted reservation: %d, %v", examined, err)
	}
	ready, err := db.GetOrder(ctx, order.ID)
	if err != nil || ready.Status != acme.StatusProcessing ||
		ready.CertificateID != "" {
		t.Fatalf("unsubmitted order changed: %v, %v", ready, err)
	}
	options, err := provider.AuthorizeSign(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	data := x509util.NewTemplateData()
	data.SetSubjectAlternativeNames(x509util.SubjectAlternativeName{
		Type: x509util.DNSType, Value: "example.test",
	})
	template, err := provisioner.CustomTemplateOptions(provider.(*provisioner.ACME).GetOptions(),
		data, x509util.DefaultLeafTemplate)
	if err != nil {
		t.Fatal(err)
	}
	options = append(options, template)
	if _, err := a.SubmitACMEMTCWithContext(ctx, engine,
		binding.RequestID, provider.GetID(), csr,
		provisioner.SignOptions{}, options...); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if examined, err := service.Step(ctx); err != nil || examined != 1 {
		t.Fatalf("submitted order reconciliation: %d, %v", examined, err)
	}
	processing, err := db.GetOrder(ctx, order.ID)
	if err != nil || processing.Status != acme.StatusProcessing ||
		processing.CertificateID != "" {
		t.Fatalf("unpublished order state: %v, %v", processing, err)
	}
	if _, err := db.GetCertificate(ctx, "mtc-"+order.ID); err == nil {
		t.Fatal("unpublished certificate became available")
	}
	if progressed, err := checkpointWorker.Step(ctx); err != nil || !progressed {
		t.Fatalf("real checkpoint publication: %v, %v", progressed, err)
	}
	if _, err := service.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if examined, err := service.Step(ctx); err != nil || examined != 1 {
		t.Fatalf("published order completion: %d, %v", examined, err)
	}
	valid, err := db.GetOrder(ctx, order.ID)
	if err != nil || valid.Status != acme.StatusValid ||
		valid.CertificateID != "mtc-"+order.ID {
		t.Fatalf("published order state: %v, %v", valid, err)
	}
	issued, err := db.GetCertificate(ctx, valid.CertificateID)
	if err != nil || issued.Leaf == nil || issued.AccountID != order.AccountID ||
		issued.OrderID != order.ID {
		t.Fatalf("persisted MTC certificate: %v, %v", issued, err)
	}
	adapter, err := authority.NewACMEMTCIssuer(a, engine,
		provider.GetID(), 2, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lifecycleOrder := createReadyOrder(time.Now().Add(time.Hour))
	csrHash := sha256.Sum256(csr.Raw)
	lifecycleBinding := acme.MTCOrderBinding{
		RequestID: sha256.Sum256([]byte("lifecycle bypass check")),
		CSRHash:   csrHash,
	}
	caIdentity, err := certificate.Name(caID)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := acme.MTCLifecycleBinding{
		Version: 1, Operation: "renew", CAIdentity: caIdentity,
		PreviousOrigin: engine.Origin(), PreviousIndex: 0,
		CSRHash: csrHash,
	}
	if _, err := db.ReserveMTCLifecycleOrder(ctx, lifecycleOrder.ID,
		account.ID, provider.GetID(), lifecycleBinding, lifecycle,
		base64.RawURLEncoding.EncodeToString([]byte("lifecycle-proof-01")),
		time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reservedLifecycle, err := db.GetOrder(ctx, lifecycleOrder.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := reservedLifecycle.FinalizeMTC(ctx, db, csr, a, adapter,
		provider.(*provisioner.ACME)); err == nil {
		t.Fatal("ordinary finalize bypassed MTC lifecycle proof")
	}
	requestContext := context.WithValue(ctx, accContextKey,
		&acme.Account{ID: order.AccountID})
	requestContext = acme.NewDatabaseContext(requestContext, db)
	requestContext = acme.NewProvisionerContext(requestContext,
		provider.(*provisioner.ACME))
	requestContext = acme.NewMTCOrderIssuerContext(requestContext, adapter)
	requestContext = acme.NewLinkerContext(requestContext,
		acme.NewLinker("example.test", "acme"))
	chiContext := chi.NewRouteContext()
	chiContext.URLParams.Add("certID", valid.CertificateID)
	requestContext = context.WithValue(requestContext,
		chi.RouteCtxKey, chiContext)
	certificateRequest := httptest.NewRequest(http.MethodPost,
		"https://example.test/acme/mtc-acme/certificate/"+valid.CertificateID,
		http.NoBody).WithContext(requestContext)
	certificateRequest.Header.Set("Accept",
		"application/pem-certificate-chain-with-properties")
	certificateResponse := httptest.NewRecorder()
	GetCertificate(certificateResponse, certificateRequest)
	if certificateResponse.Code != http.StatusOK ||
		certificateResponse.Header().Get("Content-Type") !=
			"application/pem-certificate-chain-with-properties" ||
		!bytes.Contains([]byte(certificateResponse.Header().Get("Link")),
			[]byte("acme-optional-alternate")) {
		t.Fatalf("standalone HTTP response: %d, %v",
			certificateResponse.Code, certificateResponse.Header())
	}
	propertiesBlock, remainder := pem.Decode(certificateResponse.Body.Bytes())
	if propertiesBlock == nil || propertiesBlock.Type != "CERTIFICATE PROPERTIES" {
		t.Fatal("standalone ACME properties missing")
	}
	propertyID, groups, err := transport.DecodeCertificateProperties(propertiesBlock.Bytes)
	if err != nil || !bytes.Equal(propertyID, caID) || len(groups) != 1 {
		t.Fatalf("standalone ACME trust properties: %x, %x, %v", propertyID, groups, err)
	}
	leafBlock, _ := pem.Decode(remainder)
	if leafBlock == nil || !bytes.Equal(leafBlock.Bytes, issued.Leaf.Raw) {
		t.Fatal("standalone ACME returned another certificate")
	}
	landmarkRequest := httptest.NewRequest(http.MethodPost,
		"https://example.test/acme/mtc-acme/certificate/"+valid.CertificateID+"/landmark",
		http.NoBody).WithContext(requestContext)
	landmarkRequest.Header.Set("Accept",
		"application/pem-certificate-chain-with-properties")
	landmarkResponse := httptest.NewRecorder()
	GetLandmarkCertificate(landmarkResponse, landmarkRequest)
	if landmarkResponse.Code != http.StatusAccepted ||
		landmarkResponse.Header().Get("Retry-After") != "1" {
		t.Fatalf("unavailable landmark response: %d, %v",
			landmarkResponse.Code, landmarkResponse.Header())
	}
	foreignContext := context.WithValue(requestContext, accContextKey,
		&acme.Account{ID: "foreign-account"})
	foreignResponse := httptest.NewRecorder()
	GetLandmarkCertificate(foreignResponse,
		landmarkRequest.WithContext(foreignContext))
	if foreignResponse.Code != http.StatusUnauthorized {
		t.Fatalf("foreign account read landmark: %d", foreignResponse.Code)
	}
	if _, err := engine.AllocateLandmark(time.Now(),
		time.Second, time.Hour); err != nil {
		t.Fatalf("allocate landmark: %v", err)
	}
	landmarkResponse = httptest.NewRecorder()
	GetLandmarkCertificate(landmarkResponse, landmarkRequest)
	if landmarkResponse.Code != http.StatusOK ||
		landmarkResponse.Header().Get("Content-Type") !=
			"application/pem-certificate-chain-with-properties" {
		t.Fatalf("published landmark HTTP response: %d, %v",
			landmarkResponse.Code, landmarkResponse.Header())
	}
	landmarkProperties, landmarkPEM := pem.Decode(landmarkResponse.Body.Bytes())
	if landmarkProperties == nil || landmarkProperties.Type != "CERTIFICATE PROPERTIES" {
		t.Fatal("landmark ACME properties missing")
	}
	landmarkID, landmarkGroups, err := transport.DecodeCertificateProperties(
		landmarkProperties.Bytes)
	if err != nil || len(landmarkID) <= len(caID) ||
		!bytes.Equal(landmarkID[:len(caID)], caID) || len(landmarkGroups) != 1 {
		t.Fatalf("landmark trust properties: %x, %x, %v",
			landmarkID, landmarkGroups, err)
	}
	landmarkLeaf, _ := pem.Decode(landmarkPEM)
	if landmarkLeaf == nil || bytes.Equal(landmarkLeaf.Bytes, issued.Leaf.Raw) {
		t.Fatal("landmark alternate missing or identical to standalone")
	}
	parsedLandmark, err := x509.ParseCertificate(landmarkLeaf.Bytes)
	if err != nil || !bytes.Equal(parsedLandmark.RawTBSCertificate,
		issued.Leaf.RawTBSCertificate) {
		t.Fatalf("landmark alternate changed issuance content: %v", err)
	}
	expired := createReadyOrder(time.Now().Add(time.Second))
	expiredBinding := acme.MTCOrderBinding{
		RequestID: sha256.Sum256([]byte("expired reservation")),
		CSRHash:   sha256.Sum256(csr.Raw),
	}
	if _, err := db.ReserveMTCOrder(ctx, expired.ID,
		account.ID, provider.GetID(), expiredBinding); err != nil {
		t.Fatal(err)
	}
	expiredRef := ledger.ACMEOrderRef{
		RequestID: expiredBinding.RequestID,
		CSRHash:   expiredBinding.CSRHash, OrderID: expired.ID,
		AccountID: expired.AccountID, ProvisionerID: expired.ProvisionerID,
	}
	if err := engine.BindACMEOrder(expiredRef, 2); err != nil {
		t.Fatal(err)
	}
	// ACME's clock has one-second resolution.
	time.Sleep(2 * time.Second)
	expiredService, err := acme.NewMTCCompletionService(db, a, engine, 2)
	if err != nil {
		t.Fatal(err)
	}
	if examined, err := expiredService.Step(ctx); err != nil || examined != 1 {
		t.Fatalf("reconcile expired reservation: %d, %v", examined, err)
	}
	expiredOrder, err := db.GetOrder(ctx, expired.ID)
	if err != nil || expiredOrder.Status != acme.StatusProcessing ||
		expiredOrder.CertificateID != "" {
		t.Fatalf("expired order state: %v, %v", expiredOrder, err)
	}
	refs, err := engine.ACMEOrdersAfter([32]byte{}, 2)
	if err != nil || len(refs) != 1 || refs[0].OrderID != expired.ID {
		t.Fatalf("uncertain expired reference was not retained: %v, %v", refs, err)
	}
	foreign := ref
	foreign.RequestID = sha256.Sum256([]byte("other request"))
	foreign.AccountID = "other account"
	if err := engine.BindACMEOrder(foreign, 2); err != nil {
		t.Fatal(err)
	}
	foreignService, err := acme.NewMTCCompletionService(db,
		a, engine, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreignService.Step(ctx); !errors.Is(err, acme.ErrMTCOrderState) {
		t.Fatalf("foreign binding did not stop reconciliation: %v", err)
	}
	if err := engine.ForgetACMEOrder(foreign); err != nil {
		t.Fatalf("remove deliberately foreign test binding: %v", err)
	}
	baseContext := authority.NewContext(context.Background(), a)
	baseContext = acme.NewContext(baseContext, db, acme.NewClient(),
		acme.NewLinker("", "acme"), nil)
	baseContext = acme.NewMTCOrderIssuerContext(baseContext, adapter)
	router := chi.NewRouter()
	router.Route("/acme", func(r chi.Router) { Route(r) })
	server := httptest.NewUnstartedServer(router)
	server.Config.BaseContext = func(net.Listener) context.Context { return baseContext }
	server.StartTLS()
	defer server.Close()
	accountURL := server.URL + "/acme/mtc-acme/account/" + account.ID
	nonceURL := server.URL + "/acme/mtc-acme/new-nonce"
	orderURL := server.URL + "/acme/mtc-acme/order/" + order.ID
	certificateURL := server.URL + "/acme/mtc-acme/certificate/" + valid.CertificateID
	client := server.Client()
	signupPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	newAccountBody := []byte(`{"termsOfServiceAgreed":true}`)
	newAccountResponse := signedMTCRequest(t, client, signupPrivate,
		nonceURL, "", server.URL+"/acme/mtc-acme/new-account",
		newAccountBody, "")
	newAccountLocation := newAccountResponse.Header.Get("Location")
	_, err = io.Copy(io.Discard, newAccountResponse.Body)
	newAccountResponse.Body.Close()
	if err != nil || newAccountResponse.StatusCode != http.StatusCreated ||
		newAccountLocation == "" {
		t.Fatalf("signed ACME account creation: %d, %q, %v",
			newAccountResponse.StatusCode, newAccountLocation, err)
	}
	newOrderBody, err := json.Marshal(NewOrderRequest{
		Identifiers: []acme.Identifier{{Type: acme.IP, Value: "127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	newOrderResponse := signedMTCRequest(t, client, signupPrivate,
		nonceURL, newAccountLocation,
		server.URL+"/acme/mtc-acme/new-order", newOrderBody, "")
	var newlyCreatedOrder acme.Order
	newOrderDecodeErr := json.NewDecoder(newOrderResponse.Body).
		Decode(&newlyCreatedOrder)
	newOrderResponse.Body.Close()
	if newOrderResponse.StatusCode != http.StatusCreated ||
		newOrderDecodeErr != nil || newlyCreatedOrder.ID == "" ||
		newlyCreatedOrder.Status != acme.StatusPending ||
		len(newlyCreatedOrder.AuthorizationURLs) != 1 {
		t.Fatalf("signed ACME order creation: %d, %v, %v",
			newOrderResponse.StatusCode, newlyCreatedOrder,
			newOrderDecodeErr)
	}
	authorizationResponse := signedMTCRequest(t, client, signupPrivate,
		nonceURL, newAccountLocation,
		newlyCreatedOrder.AuthorizationURLs[0], nil, "")
	var authorization acme.Authorization
	authorizationDecodeErr := json.NewDecoder(authorizationResponse.Body).
		Decode(&authorization)
	authorizationResponse.Body.Close()
	if authorizationResponse.StatusCode != http.StatusOK ||
		authorizationDecodeErr != nil || authorization.Status != acme.StatusPending {
		t.Fatalf("signed ACME authorization: %d, %v, %v",
			authorizationResponse.StatusCode, authorization,
			authorizationDecodeErr)
	}
	var httpChallenge *acme.Challenge
	for _, challenge := range authorization.Challenges {
		if challenge.Type == acme.HTTP01 {
			httpChallenge = challenge
			break
		}
	}
	if httpChallenge == nil || httpChallenge.URL == "" {
		t.Fatal("new ACME order has no HTTP-01 challenge")
	}
	signupPublic := signupPrivate.Public()
	keyAuthorization, err := acme.KeyAuthorization(httpChallenge.Token,
		&signupPublic)
	if err != nil {
		t.Fatal(err)
	}
	challengeWebroot := filepath.Join(dir, "challenge-webroot")
	if err := os.Mkdir(challengeWebroot, 0700); err != nil {
		t.Fatal(err)
	}
	challengeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		const prefix = "/.well-known/acme-challenge/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		token := strings.TrimPrefix(r.URL.Path, prefix)
		if token == httpChallenge.Token {
			if _, err := io.WriteString(w, keyAuthorization); err != nil {
				t.Errorf("write HTTP-01 key authorization: %v", err)
			}
			return
		}
		if token == "" || token != filepath.Base(token) {
			http.NotFound(w, r)
			return
		}
		response, err := os.ReadFile(filepath.Join(challengeWebroot,
			".well-known", "acme-challenge", token))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if _, err := w.Write(response); err != nil {
			t.Errorf("write HTTP-01 key authorization: %v", err)
		}
	}))
	defer challengeServer.Close()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(challengeServer.URL,
		"http://"))
	if err != nil {
		t.Fatal(err)
	}
	challengePort, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	previousChallengePort := acme.InsecurePortHTTP01
	acme.InsecurePortHTTP01 = challengePort
	defer func() { acme.InsecurePortHTTP01 = previousChallengePort }()
	challengeResponse := signedMTCRequest(t, client, signupPrivate,
		nonceURL, newAccountLocation, httpChallenge.URL, []byte(`{}`), "")
	var validatedChallenge acme.Challenge
	challengeDecodeErr := json.NewDecoder(challengeResponse.Body).
		Decode(&validatedChallenge)
	challengeResponse.Body.Close()
	if challengeResponse.StatusCode != http.StatusOK ||
		challengeDecodeErr != nil || validatedChallenge.Status != acme.StatusValid {
		t.Fatalf("network HTTP-01 validation: %d, %v, %v",
			challengeResponse.StatusCode, validatedChallenge, challengeDecodeErr)
	}
	readyOrderResponse := signedMTCRequest(t, client, signupPrivate,
		nonceURL, newAccountLocation,
		server.URL+"/acme/mtc-acme/order/"+newlyCreatedOrder.ID, nil, "")
	var readyOrder acme.Order
	readyOrderDecodeErr := json.NewDecoder(readyOrderResponse.Body).
		Decode(&readyOrder)
	readyOrderResponse.Body.Close()
	if readyOrderResponse.StatusCode != http.StatusOK ||
		readyOrderDecodeErr != nil || readyOrder.Status != acme.StatusReady {
		t.Fatalf("network validated order is not ready: %d, %v, %v",
			readyOrderResponse.StatusCode, readyOrder, readyOrderDecodeErr)
	}
	otherPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	otherPublic := otherPrivate.Public()
	otherAccount := &acme.Account{
		Key: &otherPublic, Status: acme.StatusValid,
		ProvisionerID: provider.GetID(), ProvisionerName: provider.GetName(),
	}
	if err := db.CreateAccount(ctx, otherAccount); err != nil {
		t.Fatal(err)
	}
	networkOrder := &acme.Order{
		AccountID: account.ID, ProvisionerID: provider.GetID(),
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
		Status:      acme.StatusReady, ExpiresAt: time.Now().Add(time.Hour),
		NotBefore:        time.Now().Add(-time.Minute),
		NotAfter:         time.Now().Add(time.Hour),
		AuthorizationIDs: []string{createValidAuthorization(time.Now().Add(time.Hour))},
	}
	if err := db.CreateOrder(ctx, networkOrder); err != nil {
		t.Fatal(err)
	}
	finalizeURL := server.URL + "/acme/mtc-acme/order/" + networkOrder.ID + "/finalize"
	finalizeBody, err := json.Marshal(FinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
	})
	if err != nil {
		t.Fatal(err)
	}
	foreignFinalize := signedMTCRequest(t, client, otherPrivate, nonceURL,
		server.URL+"/acme/mtc-acme/account/"+otherAccount.ID,
		finalizeURL, finalizeBody, "")
	_, err = io.Copy(io.Discard, foreignFinalize.Body)
	foreignFinalize.Body.Close()
	if err != nil || foreignFinalize.StatusCode != http.StatusUnauthorized {
		t.Fatalf("foreign signed MTC finalization: %d, %v",
			foreignFinalize.StatusCode, err)
	}
	ownerFinalize := signedMTCRequest(t, client, accountPrivate,
		nonceURL, accountURL, finalizeURL, finalizeBody, "")
	var finalizedOrder acme.Order
	finalizeResponseBody, finalizeReadErr := io.ReadAll(ownerFinalize.Body)
	ownerFinalize.Body.Close()
	if finalizeReadErr != nil {
		t.Fatal(finalizeReadErr)
	}
	finalizeDecodeErr := json.Unmarshal(finalizeResponseBody, &finalizedOrder)
	if ownerFinalize.StatusCode != http.StatusOK || finalizeDecodeErr != nil ||
		finalizedOrder.Status != acme.StatusProcessing ||
		finalizedOrder.CertificateURL != "" {
		t.Fatalf("signed MTC finalization: %d, %v, %v, %s",
			ownerFinalize.StatusCode, finalizedOrder, finalizeDecodeErr,
			finalizeResponseBody)
	}
	storedFinalizedOrder, err := db.GetOrder(ctx, networkOrder.ID)
	if err != nil || storedFinalizedOrder.MTC == nil ||
		storedFinalizedOrder.Status != acme.StatusProcessing {
		t.Fatalf("persisted MTC finalization: %v, %v", storedFinalizedOrder, err)
	}
	if submitted, err := engine.ACMEOrderSubmitted(
		storedFinalizedOrder.MTC.RequestID); err != nil || !submitted {
		t.Fatalf("network finalized order was not appended: %v, %v",
			submitted, err)
	}
	if progressed, err := checkpointWorker.Step(ctx); err != nil || !progressed {
		t.Fatalf("network finalized order checkpoint: %v, %v", progressed, err)
	}
	for i := 0; i < 3; i++ {
		if _, err := service.Step(ctx); err != nil {
			t.Fatalf("network finalized order completion: %v", err)
		}
	}
	completedNetworkOrder, err := db.GetOrder(ctx, networkOrder.ID)
	if err != nil || completedNetworkOrder.Status != acme.StatusValid ||
		completedNetworkOrder.CertificateID != "mtc-"+networkOrder.ID {
		t.Fatalf("network finalized order not completed: %v, %v",
			completedNetworkOrder, err)
	}
	networkCertificate, err := db.GetCertificate(ctx,
		completedNetworkOrder.CertificateID)
	if err != nil || networkCertificate.Leaf == nil ||
		networkCertificate.AccountID != account.ID {
		t.Fatalf("network finalized certificate not persisted: %v, %v",
			networkCertificate, err)
	}
	verifiedNetworkOrderResponse := signedMTCRequest(t, client, accountPrivate,
		nonceURL, accountURL,
		server.URL+"/acme/mtc-acme/order/"+networkOrder.ID, nil, "")
	var verifiedNetworkOrder acme.Order
	verifyOrderErr := json.NewDecoder(verifiedNetworkOrderResponse.Body).
		Decode(&verifiedNetworkOrder)
	verifiedNetworkOrderResponse.Body.Close()
	if verifiedNetworkOrderResponse.StatusCode != http.StatusOK ||
		verifyOrderErr != nil || verifiedNetworkOrder.Status != acme.StatusValid ||
		verifiedNetworkOrder.CertificateURL != server.URL+
			"/acme/mtc-acme/certificate/"+completedNetworkOrder.CertificateID {
		t.Fatalf("network finalized order retrieval: %d, %v, %v",
			verifiedNetworkOrderResponse.StatusCode,
			verifiedNetworkOrder, verifyOrderErr)
	}
	networkCertificateResponse := signedMTCRequest(t, client, accountPrivate,
		nonceURL, accountURL, verifiedNetworkOrder.CertificateURL,
		nil, "application/pem-certificate-chain-with-properties")
	networkBundle, networkReadErr := io.ReadAll(networkCertificateResponse.Body)
	networkCertificateResponse.Body.Close()
	networkProperties, networkPEM := pem.Decode(networkBundle)
	networkLeaf, _ := pem.Decode(networkPEM)
	if networkCertificateResponse.StatusCode != http.StatusOK ||
		networkReadErr != nil || networkProperties == nil ||
		networkProperties.Type != "CERTIFICATE PROPERTIES" ||
		networkLeaf == nil ||
		!bytes.Equal(networkLeaf.Bytes, networkCertificate.Leaf.Raw) {
		t.Fatalf("network finalized certificate retrieval: %d, %v",
			networkCertificateResponse.StatusCode, networkReadErr)
	}
	independentTrust := certificate.Trust{
		Mode: certificate.TrustDirectKey,
		CAID: caID, MirrorID: mirrorID, LogNumber: 1,
		CAPublic: caSigner.Public(), MirrorPublic: mirrorSigner.Public(),
		Now: time.Now(), Purpose: x509.ExtKeyUsageServerAuth,
		DNSName:    "example.test",
		Revocation: certificate.RevocationByPolicyNotRequired,
		Limits: certificate.Limits{
			MaxCSRBytes: 256 << 10, MaxCertificateBytes: 256 << 10,
			MaxProofBytes: 64 << 10, MaxCosignatures: 4,
			MaxExtensions: 8, MaxExtensionBytes: 4096,
			MaxASN1Depth: 32, MaxASN1Elements: 10000,
		},
	}
	if _, err := certificate.VerifyStandalone(networkLeaf.Bytes,
		independentTrust); err != nil {
		t.Fatalf("network finalized proof failed independent validation: %v", err)
	}
	loopbackCSR, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}},
		private)
	if err != nil {
		t.Fatal(err)
	}
	loopbackFinalizeBody, err := json.Marshal(FinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(loopbackCSR),
	})
	if err != nil {
		t.Fatal(err)
	}
	loopbackFinalize := signedMTCRequest(t, client, signupPrivate,
		nonceURL, newAccountLocation, readyOrder.FinalizeURL,
		loopbackFinalizeBody, "")
	var loopbackProcessing acme.Order
	loopbackFinalizeErr := json.NewDecoder(loopbackFinalize.Body).
		Decode(&loopbackProcessing)
	loopbackFinalize.Body.Close()
	if loopbackFinalize.StatusCode != http.StatusOK ||
		loopbackFinalizeErr != nil ||
		loopbackProcessing.Status != acme.StatusProcessing ||
		loopbackProcessing.CertificateURL != "" {
		t.Fatalf("HTTP-01 order MTC finalization: %d, %v, %v",
			loopbackFinalize.StatusCode, loopbackProcessing, loopbackFinalizeErr)
	}
	if progressed, err := checkpointWorker.Step(ctx); err != nil || !progressed {
		t.Fatalf("HTTP-01 order checkpoint: %v, %v", progressed, err)
	}
	for i := 0; i < 3; i++ {
		if _, err := service.Step(ctx); err != nil {
			t.Fatalf("HTTP-01 order completion: %v", err)
		}
	}
	loopbackOrderResponse := signedMTCRequest(t, client, signupPrivate,
		nonceURL, newAccountLocation,
		server.URL+"/acme/mtc-acme/order/"+readyOrder.ID, nil, "")
	var loopbackValid acme.Order
	loopbackOrderErr := json.NewDecoder(loopbackOrderResponse.Body).
		Decode(&loopbackValid)
	loopbackOrderResponse.Body.Close()
	if loopbackOrderResponse.StatusCode != http.StatusOK ||
		loopbackOrderErr != nil || loopbackValid.Status != acme.StatusValid ||
		loopbackValid.CertificateURL == "" {
		t.Fatalf("HTTP-01 order completion response: %d, %v, %v",
			loopbackOrderResponse.StatusCode, loopbackValid, loopbackOrderErr)
	}
	loopbackCertificateResponse := signedMTCRequest(t, client, signupPrivate,
		nonceURL, newAccountLocation, loopbackValid.CertificateURL,
		nil, "application/pem-certificate-chain-with-properties")
	loopbackBundle, loopbackReadErr := io.ReadAll(loopbackCertificateResponse.Body)
	loopbackCertificateResponse.Body.Close()
	loopbackProperties, loopbackPEM := pem.Decode(loopbackBundle)
	loopbackLeaf, _ := pem.Decode(loopbackPEM)
	if loopbackCertificateResponse.StatusCode != http.StatusOK ||
		loopbackReadErr != nil || loopbackProperties == nil ||
		loopbackLeaf == nil {
		t.Fatalf("HTTP-01 order certificate response: %d, %v",
			loopbackCertificateResponse.StatusCode, loopbackReadErr)
	}
	loopbackTrust := independentTrust
	loopbackTrust.DNSName = "127.0.0.1"
	if _, err := certificate.VerifyStandalone(loopbackLeaf.Bytes,
		loopbackTrust); err != nil {
		t.Fatalf("HTTP-01 order proof failed independent validation: %v", err)
	}
	verifyMTCWithBigfootCLI(t, server, signupPrivate, newAccountLocation,
		server.URL+"/acme/mtc-acme/order/"+readyOrder.ID,
		loopbackTrust, loopbackLeaf.Bytes)
	completeCLIOrder := func() {
		if progressed, err := checkpointWorker.Step(ctx); err != nil || !progressed {
			t.Fatalf("CLI MTC checkpoint: %v, %v", progressed, err)
		}
		for i := 0; i < 3; i++ {
			if _, err := service.Step(ctx); err != nil {
				t.Fatalf("CLI MTC completion: %v", err)
			}
		}
	}
	issueAndRetrieveMTCWithBigfootCLI(t, server, challengeWebroot, "",
		signupPrivate, loopbackCSR, loopbackTrust, completeCLIOrder, nil)
	challengeServer.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	standalonePort := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	acme.InsecurePortHTTP01 = standalonePort
	issueAndRetrieveMTCWithBigfootCLI(t, server, "",
		"127.0.0.1:"+strconv.Itoa(standalonePort),
		signupPrivate, loopbackCSR, loopbackTrust, completeCLIOrder,
		func(der []byte) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("parse CLI MTC certificate for revocation check: %v", err)
			}
			revoked, err := a.IsRevoked(cert.SerialNumber.String())
			if err != nil || !revoked {
				t.Fatalf("CLI MTC revocation was not persisted: %v, %v", revoked, err)
			}
		})
	foreignOrderResponse := signedMTCRequest(t, client, otherPrivate, nonceURL,
		server.URL+"/acme/mtc-acme/account/"+otherAccount.ID,
		orderURL, nil, "")
	_, err = io.Copy(io.Discard, foreignOrderResponse.Body)
	foreignOrderResponse.Body.Close()
	if err != nil || foreignOrderResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("foreign signed MTC order retrieval: %d, %v",
			foreignOrderResponse.StatusCode, err)
	}
	ownerOrderResponse := signedMTCRequest(t, client, accountPrivate,
		nonceURL, accountURL, orderURL, nil, "")
	var retrievedOrder acme.Order
	orderDecodeErr := json.NewDecoder(ownerOrderResponse.Body).Decode(&retrievedOrder)
	ownerOrderResponse.Body.Close()
	if ownerOrderResponse.StatusCode != http.StatusOK || orderDecodeErr != nil ||
		retrievedOrder.Status != acme.StatusValid ||
		retrievedOrder.CertificateURL != certificateURL {
		t.Fatalf("signed MTC order retrieval: %d, %v, %v",
			ownerOrderResponse.StatusCode, retrievedOrder, orderDecodeErr)
	}
	foreignSignedResponse := signedMTCRequest(t, client, otherPrivate, nonceURL,
		server.URL+"/acme/mtc-acme/account/"+otherAccount.ID,
		certificateURL, nil, "application/pem-certificate-chain-with-properties")
	_, err = io.Copy(io.Discard, foreignSignedResponse.Body)
	foreignSignedResponse.Body.Close()
	if err != nil || foreignSignedResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("foreign signed MTC retrieval: %d, %v",
			foreignSignedResponse.StatusCode, err)
	}
	fullResponse := signedMTCRequest(t, client, accountPrivate, nonceURL, accountURL,
		certificateURL, nil, "application/pem-certificate-chain-with-properties")
	fullBody, err := io.ReadAll(fullResponse.Body)
	fullResponse.Body.Close()
	if err != nil || fullResponse.StatusCode != http.StatusOK {
		t.Fatalf("signed ACME MTC retrieval: %d, %v", fullResponse.StatusCode, err)
	}
	fullProperties, fullPEM := pem.Decode(fullBody)
	fullLeaf, _ := pem.Decode(fullPEM)
	if fullProperties == nil || fullProperties.Type != "CERTIFICATE PROPERTIES" ||
		fullLeaf == nil || !bytes.Equal(fullLeaf.Bytes, issued.Leaf.Raw) {
		t.Fatal("signed ACME MTC retrieval changed the certificate")
	}
	landmarkURL := certificateURL + "/landmark"
	relativeResponse := signedMTCRequest(t, client, accountPrivate,
		nonceURL, accountURL, landmarkURL, nil,
		"application/pem-certificate-chain-with-properties")
	relativeBody, err := io.ReadAll(relativeResponse.Body)
	relativeResponse.Body.Close()
	if err != nil || relativeResponse.StatusCode != http.StatusOK {
		t.Fatalf("signed ACME landmark retrieval: %d, %v",
			relativeResponse.StatusCode, err)
	}
	relativeProperties, relativePEM := pem.Decode(relativeBody)
	relativeLeaf, _ := pem.Decode(relativePEM)
	if relativeProperties == nil || relativeProperties.Type != "CERTIFICATE PROPERTIES" ||
		relativeLeaf == nil || bytes.Equal(relativeLeaf.Bytes, issued.Leaf.Raw) {
		t.Fatal("signed ACME landmark retrieval used the standalone proof")
	}
	verifyRelativeMTCWithBigfootCLI(t, server, accountPrivate, accountURL,
		orderURL, independentTrust, caID, journal, replica, relativeLeaf.Bytes)
	cycleNow := time.Now().UTC()
	cycleOrder := &acme.Order{
		AccountID: account.ID, ProvisionerID: provider.GetID(),
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
		Status:      acme.StatusReady, ExpiresAt: cycleNow.Add(time.Hour),
		NotBefore:        cycleNow.Add(-time.Minute),
		NotAfter:         cycleNow.Add(time.Hour),
		AuthorizationIDs: []string{createValidAuthorization(cycleNow.Add(time.Hour))},
	}
	if err := db.CreateOrder(ctx, cycleOrder); err != nil {
		t.Fatal(err)
	}
	cycleBinding := acme.MTCLifecycleBinding{
		Version: 1, Operation: "renew", CAIdentity: caIdentity,
		PreviousOrigin: engine.Origin(),
		PreviousIndex:  issued.Leaf.SerialNumber.Uint64() & (1<<48 - 1),
		CSRHash:        sha256.Sum256(csr.Raw),
	}
	cycleJTI := base64.RawURLEncoding.EncodeToString(
		[]byte("lifecycle-finalize-01"))
	if err := cycleOrder.FinalizeMTCLifecycle(ctx, db, csr, a, adapter,
		provider.(*provisioner.ACME), cycleBinding, cycleJTI,
		cycleNow.Add(time.Minute)); err != nil {
		t.Fatalf("real MTC lifecycle reservation and submission: %v", err)
	}
	cycleStored, err := db.GetOrder(ctx, cycleOrder.ID)
	if err != nil || cycleStored.Status != acme.StatusProcessing ||
		cycleStored.MTCLifecycle == nil ||
		*cycleStored.MTCLifecycle != cycleBinding {
		t.Fatalf("MTC lifecycle order was not durably processing: %v, %v",
			cycleStored, err)
	}
	if err := cycleStored.FinalizeMTCLifecycle(ctx, db, csr, a, adapter,
		provider.(*provisioner.ACME), cycleBinding, cycleJTI,
		cycleNow.Add(time.Minute)); err != nil {
		t.Fatalf("same lifecycle intent could not retry: %v", err)
	}
	if err := cycleStored.FinalizeMTC(ctx, db, csr, a, adapter,
		provider.(*provisioner.ACME)); err == nil {
		t.Fatal("ordinary finalize bypassed processing lifecycle order")
	}
	revokeBody, err := json.Marshal(revokePayload{
		Certificate: base64.RawURLEncoding.EncodeToString(issued.Leaf.Raw),
	})
	if err != nil {
		t.Fatal(err)
	}
	revokeContext := authority.NewContext(requestContext, a)
	revokeContext = context.WithValue(revokeContext, accContextKey,
		&acme.Account{ID: order.AccountID, Status: acme.StatusValid})
	revokeContext = context.WithValue(revokeContext, jwsContextKey,
		&jose.JSONWebSignature{Signatures: []jose.Signature{{
			Protected: jose.Header{KeyID: "account"},
		}}})
	revokeContext = context.WithValue(revokeContext, payloadContextKey,
		&payloadInfo{value: revokeBody})
	revokeRequest := httptest.NewRequest(http.MethodPost,
		"https://example.test/acme/mtc-acme/revoke-cert", http.NoBody)
	wrongRole := acme.NewMTCOrderIssuerContext(revokeContext, nil)
	wrongRoleResponse := httptest.NewRecorder()
	RevokeCert(wrongRoleResponse, revokeRequest.WithContext(wrongRole))
	if wrongRoleResponse.Code != http.StatusBadRequest {
		t.Fatalf("MTC revocation without MTC role: %d", wrongRoleResponse.Code)
	}
	missingRevocation := acme.NewMTCOrderIssuerContext(revokeContext,
		orderOnlyMTCIssuer{adapter})
	missingResponse := httptest.NewRecorder()
	RevokeCert(missingResponse, revokeRequest.WithContext(missingRevocation))
	if missingResponse.Code != http.StatusNotImplemented {
		t.Fatalf("MTC revocation without revocation capability: %d",
			missingResponse.Code)
	}
	if revoked, err := a.IsRevoked(issued.Leaf.SerialNumber.String()); err != nil || revoked {
		t.Fatalf("rejected MTC revocation changed state: %v, %v", revoked, err)
	}
	revokeResponse := signedMTCRequest(t, client, accountPrivate, nonceURL, accountURL,
		server.URL+"/acme/mtc-acme/revoke-cert", revokeBody, "")
	revokeResult, err := io.ReadAll(revokeResponse.Body)
	revokeResponse.Body.Close()
	if err != nil || revokeResponse.StatusCode != http.StatusOK {
		t.Fatalf("signed ACME MTC revocation: %d, %v, %s",
			revokeResponse.StatusCode, err, revokeResult)
	}
	if revoked, err := a.IsRevoked(issued.Leaf.SerialNumber.String()); err != nil || !revoked {
		t.Fatalf("authorized MTC revocation missing: %v, %v", revoked, err)
	}
}
