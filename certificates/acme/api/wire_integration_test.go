package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/go-chi/chi/v5"
	nosqlDB "github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"
)

const (
	baseURL      = "test.ca.smallstep.com"
	linkerPrefix = "acme"
)

func newWireProvisionerWithOptions(t *testing.T, options *provisioner.Options) *provisioner.ACME {
	t.Helper()
	prov := &provisioner.ACME{
		Type:    "ACME",
		Name:    "test@acme-<test>provisioner.com",
		Options: options,
		Challenges: []provisioner.ACMEChallenge{
			provisioner.WIREOIDC_01,
			provisioner.WIREDPOP_01,
		},
	}

	err := prov.Init(provisioner.Config{
		Claims: config.GlobalProvisionerClaims,
	})
	require.NoError(t, err)

	return prov
}

func mutateStoredWireOrderDeviceID(t *testing.T, rawDB nosqlDB.DB, orderID, newValue string) {
	var wireIntegrationOrderTable = []byte("acme_order_core_v3")
	oldValue, err := rawDB.Get(wireIntegrationOrderTable, []byte(orderID))
	require.NoError(t, err)

	var stored map[string]json.RawMessage
	err = json.Unmarshal(oldValue, &stored)
	require.NoError(t, err)

	var identifiers []acme.Identifier
	err = json.Unmarshal(stored["identifiers"], &identifiers)
	require.NoError(t, err)

	replaced := false
	for i, identifier := range identifiers {
		if identifier.Type == acme.WireDevice {
			identifiers[i].Value = newValue
			replaced = true
			break
		}
	}
	require.True(t, replaced)

	stored["identifiers"], err = json.Marshal(identifiers)
	require.NoError(t, err)

	newStoredValue, err := json.Marshal(stored)
	require.NoError(t, err)

	_, swapped, err := rawDB.CmpAndSwap(wireIntegrationOrderTable, []byte(orderID), oldValue, newStoredValue)
	require.NoError(t, err)
	require.True(t, swapped)
}

// TODO(hs): replace with test CA server + acmez based test client for
// more realistic integration test?
func TestWireIntegration(t *testing.T) {
	runWireIntegration(t, nil, nil)
}

func TestWireIntegration_DBMutation_GetOrderWireDeviceMismatch(t *testing.T) {
	runWireIntegration(t, func(t *testing.T, rawDB nosqlDB.DB, order *acme.Order) {
		const substitutedWireDevice = `{
			"name": "Smith, Alice M (QA)",
			"domain": "example.com",
			"client-id": "wireapp://lJGYPz0ZRq2kvc_XpdaDlA!deadbeefdeadbeef@example.com",
			"handle": "wireapp://%40alice.smith.qa@example.com"
		}`
		mutateStoredWireOrderDeviceID(t, rawDB, order.ID, substitutedWireDevice)
	}, func(t *testing.T, res *http.Response, body []byte) {
		require.Equal(t, http.StatusInternalServerError, res.StatusCode)

		var acmeErr acme.Error
		err := json.Unmarshal(bytes.TrimSpace(body), &acmeErr)
		require.NoError(t, err)
		require.Equal(t, acme.NewError(acme.ErrorServerInternalType, "").Type, acmeErr.Type)
		require.Equal(t, "The server experienced an internal error", acmeErr.Detail)
	})
}

func runWireIntegration(
	t *testing.T,
	beforeFinalize func(t *testing.T, rawDB nosqlDB.DB, order *acme.Order),
	checkFinalizeResponse func(t *testing.T, res *http.Response, body []byte),
) {
	t.Helper()

	accessTokenSignerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	require.NoError(t, err)

	accessTokenSignerPEMBlock, err := pemutil.Serialize(accessTokenSignerJWK.Public().Key)
	require.NoError(t, err)
	accessTokenSignerPEMBytes := pem.EncodeToMemory(accessTokenSignerPEMBlock)

	accessTokenSigner, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(accessTokenSignerJWK.Algorithm),
		Key:       accessTokenSignerJWK,
	}, new(jose.SignerOptions))
	require.NoError(t, err)

	oidcTokenSignerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	require.NoError(t, err)
	oidcTokenSigner, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(oidcTokenSignerJWK.Algorithm),
		Key:       oidcTokenSignerJWK,
	}, new(jose.SignerOptions))
	require.NoError(t, err)

	prov := newWireProvisionerWithOptions(t, &provisioner.Options{
		X509: &provisioner.X509Options{
			Template: `{
				"subject": {
					"organization": "WireTest",
					"commonName": {{ toJson .Oidc.name }}
				},
				"uris": [{{ toJson .Oidc.preferred_username }}, {{ toJson .Dpop.sub }}],
				"keyUsage": ["digitalSignature"],
				"extKeyUsage": ["clientAuth"]
			}`,
		},
		Wire: &wire.Options{
			OIDC: &wire.OIDCOptions{
				Provider: &wire.Provider{
					IssuerURL:   "https://issuer.example.com",
					AuthURL:     "",
					TokenURL:    "",
					JWKSURL:     "",
					UserInfoURL: "",
					Algorithms:  []string{"ES256"},
				},
				Config: &wire.Config{
					ClientID:                   "integration test",
					SignatureAlgorithms:        []string{"ES256"},
					SkipClientIDCheck:          true,
					SkipExpiryCheck:            true,
					SkipIssuerCheck:            true,
					InsecureSkipSignatureCheck: true, // NOTE: this skips actual token verification
					Now:                        time.Now,
				},
				TransformTemplate: "",
			},
			DPOP: &wire.DPOPOptions{
				SigningKey: accessTokenSignerPEMBytes,
				Target:     "https://issuer.example.com",
			},
		},
	})

	// mock provisioner and linker
	ctx := context.Background()
	ctx = acme.NewProvisionerContext(ctx, prov)
	ctx = acme.NewLinkerContext(ctx, acme.NewLinker(baseURL, linkerPrefix))

	// create temporary BoltDB file
	file, err := os.CreateTemp(os.TempDir(), "integration-db-")
	require.NoError(t, err)

	t.Log("database file name:", file.Name())
	dbFn := file.Name()
	err = file.Close()
	require.NoError(t, err)

	// The CA and ACME interface share one real transaction store.
	authStore, err := db.New(&db.Config{Type: "bbolt", DataSource: dbFn})
	require.NoError(t, err)
	t.Cleanup(func() { _ = authStore.Shutdown() })
	rawDB, ok := authStore.(*db.DB)
	require.True(t, ok)

	cfg, err := config.LoadConfiguration("../../ca/testdata/ca.json")
	require.NoError(t, err)
	secrets, err := filepath.Abs("../../ca/testdata/secrets")
	require.NoError(t, err)
	cfg.Root = []string{filepath.Join(secrets, "root_ca.crt")}
	cfg.IntermediateCert = filepath.Join(secrets, "intermediate_ca.crt")
	cfg.IntermediateKey = filepath.Join(secrets, "intermediate_ca_key")
	cfg.FederatedRoots = []string{filepath.Join(secrets, "federated_ca.crt")}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, prov)
	auth, err := authority.New(cfg, authority.WithDatabase(authStore))
	require.NoError(t, err)
	t.Cleanup(auth.CloseForReload)
	ctx = authority.NewContext(ctx, auth)

	// create tables
	db, err := nosql.New(rawDB)
	require.NoError(t, err)
	initializeEmptyACMEOrdersV3Test(t, rawDB, db)

	// make DB available to handlers
	ctx = acme.NewDatabaseContext(ctx, db)

	// simulate signed payloads by making the signing key available in ctx
	jwk, err := jose.GenerateJWK("OKP", "", "EdDSA", "sig", "", 0)
	require.NoError(t, err)

	ed25519PrivKey, ok := jwk.Key.(ed25519.PrivateKey)
	require.True(t, ok)

	dpopSigner, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
		Key:       jwk,
	}, new(jose.SignerOptions))
	require.NoError(t, err)

	ed25519PubKey, ok := ed25519PrivKey.Public().(ed25519.PublicKey)
	require.True(t, ok)

	jwk.Key = ed25519PubKey
	ctx = context.WithValue(ctx, jwkContextKey, jwk)

	// get directory
	dir := func(ctx context.Context) (dir Directory) {
		req := httptest.NewRequest(http.MethodGet, "/foo/bar", http.NoBody)
		req = req.WithContext(ctx)
		w := httptest.NewRecorder()

		GetDirectory(w, req)
		res := w.Result()
		require.Equal(t, http.StatusOK, res.StatusCode)

		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)

		err = json.Unmarshal(bytes.TrimSpace(body), &dir)
		require.NoError(t, err)

		return
	}(ctx)
	t.Log("directory:", dir)

	// get nonce
	nonce := func(ctx context.Context) (nonce string) {
		req := httptest.NewRequest(http.MethodGet, dir.NewNonce, http.NoBody).WithContext(ctx)
		w := httptest.NewRecorder()
		addNonce(GetNonce)(w, req)
		res := w.Result()
		require.Equal(t, http.StatusNoContent, res.StatusCode)

		nonce = res.Header["Replay-Nonce"][0]
		return
	}(ctx)
	t.Log("nonce:", nonce)

	// create new account
	acc := func(ctx context.Context) (acc *acme.Account) {
		// create payload
		nar := &NewAccountRequest{
			Contact: []string{"foo", "bar"},
		}
		rawNar, err := json.Marshal(nar)
		require.NoError(t, err)

		// create account
		ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: rawNar})
		req := httptest.NewRequest(http.MethodGet, dir.NewAccount, http.NoBody).WithContext(ctx)
		w := httptest.NewRecorder()
		NewAccount(w, req)

		res := w.Result()
		require.Equal(t, http.StatusCreated, res.StatusCode)

		body, err := io.ReadAll(res.Body)
		defer res.Body.Close()
		require.NoError(t, err)

		err = json.Unmarshal(bytes.TrimSpace(body), &acc)
		require.NoError(t, err)

		locationParts := strings.Split(res.Header["Location"][0], "/")
		acc, err = db.GetAccount(ctx, locationParts[len(locationParts)-1])
		require.NoError(t, err)

		return
	}(ctx)
	ctx = context.WithValue(ctx, accContextKey, acc)
	t.Log("account ID:", acc.ID)

	// new order
	order := func(ctx context.Context) (order *acme.Order) {
		nor := &NewOrderRequest{
			Identifiers: []acme.Identifier{
				{
					Type:  "wireapp-user",
					Value: `{"name": "Smith, Alice M (QA)", "domain": "example.com", "handle": "wireapp://%40alice.smith.qa@example.com"}`,
				},
				{
					Type:  "wireapp-device",
					Value: `{"name": "Smith, Alice M (QA)", "domain": "example.com", "client-id": "wireapp://lJGYPz0ZRq2kvc_XpdaDlA!ed416ce8ecdd9fad@example.com", "handle": "wireapp://%40alice.smith.qa@example.com"}`,
				},
			},
		}
		b, err := json.Marshal(nor)
		require.NoError(t, err)

		ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: b})
		req := httptest.NewRequest("POST", "https://random.local/", http.NoBody)
		req = req.WithContext(ctx)
		w := httptest.NewRecorder()
		NewOrder(w, req)

		res := w.Result()
		require.Equal(t, http.StatusCreated, res.StatusCode)

		body, err := io.ReadAll(res.Body)
		defer res.Body.Close()
		require.NoError(t, err)

		err = json.Unmarshal(bytes.TrimSpace(body), &order)
		require.NoError(t, err)

		order, err = db.GetOrder(ctx, order.ID)
		require.NoError(t, err)

		return
	}(ctx)
	t.Log("authzs IDs:", order.AuthorizationIDs)

	// get authorization
	getAuthz := func(ctx context.Context, authzID string) (az *acme.Authorization) {
		chiCtx := chi.NewRouteContext()
		chiCtx.URLParams.Add("authzID", authzID)
		ctx = context.WithValue(ctx, chi.RouteCtxKey, chiCtx)

		req := httptest.NewRequest(http.MethodGet, "https://random.local/", http.NoBody).WithContext(ctx)
		w := httptest.NewRecorder()
		GetAuthorization(w, req)

		res := w.Result()
		require.Equal(t, http.StatusOK, res.StatusCode)

		body, err := io.ReadAll(res.Body)
		defer res.Body.Close()
		require.NoError(t, err)

		err = json.Unmarshal(bytes.TrimSpace(body), &az)
		require.NoError(t, err)

		az, err = db.GetAuthorization(ctx, authzID)
		require.NoError(t, err)

		return
	}
	for _, azID := range order.AuthorizationIDs {
		az := getAuthz(ctx, azID)
		for _, challenge := range az.Challenges {
			challengeURL := acme.NewLinker(baseURL, linkerPrefix).GetLink(ctx,
				acme.ChallengeLinkType, az.ID, challenge.ID)
			chiCtx := chi.NewRouteContext()
			chiCtx.URLParams.Add("authzID", az.ID)
			chiCtx.URLParams.Add("chID", challenge.ID)
			ctx = context.WithValue(ctx, chi.RouteCtxKey, chiCtx)

			var payload []byte
			switch challenge.Type {
			case acme.WIREDPOP01:
				dpopBytes, err := json.Marshal(struct {
					jose.Claims
					Challenge string `json:"chal,omitempty"`
					Name      string `json:"name,omitempty"`
					Handle    string `json:"handle,omitempty"`
					Nonce     string `json:"nonce,omitempty"`
					HTU       string `json:"htu,omitempty"`
				}{
					Claims: jose.Claims{
						Subject:  "wireapp://lJGYPz0ZRq2kvc_XpdaDlA!ed416ce8ecdd9fad@example.com",
						Audience: []string{challengeURL},
						Expiry:   jose.NewNumericDate(time.Now().Add(time.Minute)),
					},
					Challenge: challenge.Token,
					Name:      "Smith, Alice M (QA)",
					Handle:    "wireapp://%40alice.smith.qa@example.com",
					Nonce:     "nonce",
					HTU:       "https://issuer.example.com",
				})
				require.NoError(t, err)
				dpop, err := dpopSigner.Sign(dpopBytes)
				require.NoError(t, err)
				proof, err := dpop.CompactSerialize()
				require.NoError(t, err)
				tokenBytes, err := json.Marshal(struct {
					jose.Claims
					Challenge string `json:"chal,omitempty"`
					Nonce     string `json:"nonce,omitempty"`
					Cnf       struct {
						Kid string `json:"kid,omitempty"`
					} `json:"cnf"`
					Proof      string `json:"proof,omitempty"`
					ClientID   string `json:"client_id"`
					APIVersion int    `json:"api_version"`
					Scope      string `json:"scope"`
				}{
					Claims: jose.Claims{
						Issuer:   "https://issuer.example.com",
						Audience: []string{challengeURL},
						Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
					},
					Challenge: challenge.Token,
					Nonce:     "nonce",
					Cnf: struct {
						Kid string `json:"kid,omitempty"`
					}{
						Kid: jwk.KeyID,
					},
					Proof:      proof,
					ClientID:   "wireapp://lJGYPz0ZRq2kvc_XpdaDlA!ed416ce8ecdd9fad@example.com",
					APIVersion: 5,
					Scope:      "wire_client_id",
				})

				require.NoError(t, err)
				signed, err := accessTokenSigner.Sign(tokenBytes)
				require.NoError(t, err)
				accessToken, err := signed.CompactSerialize()
				require.NoError(t, err)

				p, err := json.Marshal(struct {
					AccessToken string `json:"access_token"`
				}{
					AccessToken: accessToken,
				})
				require.NoError(t, err)
				payload = p
			case acme.WIREOIDC01:
				keyAuth, err := acme.KeyAuthorization(challenge.Token, jwk)
				require.NoError(t, err)
				tokenBytes, err := json.Marshal(struct {
					jose.Claims
					Name              string `json:"name,omitempty"`
					PreferredUsername string `json:"preferred_username,omitempty"`
					KeyAuth           string `json:"keyauth"`
					ACMEAudience      string `json:"acme_aud"`
				}{
					Claims: jose.Claims{
						Issuer:   "https://issuer.example.com",
						Audience: []string{challengeURL},
						Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
					},
					Name:              "Smith, Alice M (QA)",
					PreferredUsername: "wireapp://%40alice.smith.qa@example.com",
					KeyAuth:           keyAuth,
					ACMEAudience:      challengeURL,
				})
				require.NoError(t, err)
				signed, err := oidcTokenSigner.Sign(tokenBytes)
				require.NoError(t, err)
				idToken, err := signed.CompactSerialize()
				require.NoError(t, err)
				p, err := json.Marshal(struct {
					IDToken string `json:"id_token"`
				}{
					IDToken: idToken,
				})
				require.NoError(t, err)
				payload = p
			default:
				require.Fail(t, "unexpected challenge payload type")
			}

			ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: payload})

			req := httptest.NewRequest(http.MethodGet, "https://random.local/", http.NoBody).WithContext(ctx)
			w := httptest.NewRecorder()
			GetChallenge(w, req)

			res := w.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)

			body, err := io.ReadAll(res.Body)
			defer res.Body.Close() //nolint:gocritic // close the body
			require.NoError(t, err)

			err = json.Unmarshal(bytes.TrimSpace(body), &challenge)
			require.NoError(t, err)

			t.Log("challenge:", challenge.ID, challenge.Status)
		}
	}

	// get order
	updatedOrder := func(ctx context.Context) (updatedOrder *acme.Order) {
		chiCtx := chi.NewRouteContext()
		chiCtx.URLParams.Add("ordID", order.ID)
		ctx = context.WithValue(ctx, chi.RouteCtxKey, chiCtx)

		req := httptest.NewRequest(http.MethodGet, "https://random.local/", http.NoBody).WithContext(ctx)
		w := httptest.NewRecorder()
		GetOrder(w, req)

		res := w.Result()
		require.Equal(t, http.StatusOK, res.StatusCode)

		body, err := io.ReadAll(res.Body)
		defer res.Body.Close()
		require.NoError(t, err)

		err = json.Unmarshal(bytes.TrimSpace(body), &updatedOrder)
		require.NoError(t, err)

		require.Equal(t, acme.StatusReady, updatedOrder.Status)

		return
	}(ctx)
	t.Log("updated order status:", updatedOrder.Status)
	if beforeFinalize != nil {
		beforeFinalize(t, rawDB, order)
	}

	// finalize order
	finalizedOrder := func(ctx context.Context) (finalizedOrder *acme.Order) {
		qUserID, err := url.Parse("wireapp://lJGYPz0ZRq2kvc_XpdaDlA!ed416ce8ecdd9fad@example.com")
		require.NoError(t, err)

		qUserName, err := url.Parse("wireapp://%40alice.smith.qa@example.com")
		require.NoError(t, err)

		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)

		csrTemplate := &x509.CertificateRequest{
			Subject: pkix.Name{
				Organization: []string{"example.com"},
				ExtraNames: []pkix.AttributeTypeAndValue{
					{
						Type:  asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 3, 1, 241},
						Value: "Smith, Alice M (QA)",
					},
				},
			},
			URIs: []*url.URL{
				qUserName,
				qUserID,
			},
			SignatureAlgorithm: x509.PureEd25519,
		}

		csr, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, priv)
		require.NoError(t, err)

		fr := FinalizeRequest{CSR: base64.RawURLEncoding.EncodeToString(csr)}
		frRaw, err := json.Marshal(fr)
		require.NoError(t, err)

		ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: frRaw})

		chiCtx := chi.NewRouteContext()
		chiCtx.URLParams.Add("ordID", order.ID)
		ctx = context.WithValue(ctx, chi.RouteCtxKey, chiCtx)

		req := httptest.NewRequest(http.MethodGet, "https://random.local/", http.NoBody).WithContext(ctx)
		w := httptest.NewRecorder()
		FinalizeOrder(w, req)

		res := w.Result()
		body, err := io.ReadAll(res.Body)
		defer res.Body.Close()
		require.NoError(t, err)
		if checkFinalizeResponse != nil {
			checkFinalizeResponse(t, res, body)
			_, err = rawDB.Get([]byte("acme_classic_finalization"),
				[]byte(order.ID))
			require.True(t, nosqlDB.IsErrNotFound(err),
				"tampered order reached signing reservation: %v", err)
			return nil
		}
		require.Equal(t, http.StatusOK, res.StatusCode)

		err = json.Unmarshal(bytes.TrimSpace(body), &finalizedOrder)
		require.NoError(t, err)

		require.Equal(t, acme.StatusValid, finalizedOrder.Status)

		finalizedOrder, err = db.GetOrder(ctx, order.ID)
		require.NoError(t, err)
		require.NotEmpty(t, finalizedOrder.CertificateID)
		issued, err := db.GetCertificate(ctx, finalizedOrder.CertificateID)
		require.NoError(t, err)
		require.Equal(t, finalizedOrder.CertificateID, issued.ID)
		require.Equal(t, order.ID, issued.OrderID)
		require.NotNil(t, issued.Leaf)
		require.Equal(t, "Smith, Alice M (QA)", issued.Leaf.Subject.CommonName)
		encodedUserID, err := url.Parse(
			"wireapp://lJGYPz0ZRq2kvc_XpdaDlA%21ed416ce8ecdd9fad@example.com")
		require.NoError(t, err)
		require.Equal(t, []*url.URL{qUserName, encodedUserID}, issued.Leaf.URIs)

		return
	}(ctx)
	if finalizedOrder != nil {
		t.Log("finalized order status:", finalizedOrder.Status)
	}
}
