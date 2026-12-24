// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// FinalizeMTCLifecycleOrder sends an experimental Bigfoot CA ACME renew or
// rekey proof. The caller supplies an already authorized, ready order and
// owns the old signer and exact certificate DER. This method verifies the
// advertised capability and binds the proof to the account, order, CSR,
// provisioner and CA identity; server authorization remains independent.
// proofLimit and headerLimit are positive byte limits for the compact JWS.
// The proof is valid for 120 seconds, subject to the CA's policy.
func (c *ACMEClient) FinalizeMTCLifecycleOrder(endpoint, orderID,
	operation string, csr *x509.CertificateRequest, previousDER []byte,
	oldSigner crypto.Signer, caID []byte, proofLimit, headerLimit int64,
) error {
	return c.FinalizeMTCLifecycleOrderContext(context.Background(), endpoint, orderID,
		operation, csr, previousDER, oldSigner, caID, proofLimit, headerLimit)
}

// FinalizeMTCLifecycleOrderContext uses the default proof lifetime and the
// caller's cancellation boundary for the entire ACME exchange.
func (c *ACMEClient) FinalizeMTCLifecycleOrderContext(ctx context.Context, endpoint, orderID,
	operation string, csr *x509.CertificateRequest, previousDER []byte,
	oldSigner crypto.Signer, caID []byte, proofLimit, headerLimit int64,
) error {
	return c.FinalizeMTCLifecycleOrderWithLifetimeContext(ctx, endpoint, orderID,
		operation, csr, previousDER, oldSigner, caID, proofLimit,
		headerLimit, 120*time.Second)
}

// FinalizeMTCLifecycleOrderWithLifetime uses the selected old-key proof
// lifetime. The server independently enforces its configured maximum.
// proofLifetime must be at least one whole second because version-1 JWS
// time claims use Unix seconds. Invalid input fails before any network call.
func (c *ACMEClient) FinalizeMTCLifecycleOrderWithLifetime(endpoint, orderID,
	operation string, csr *x509.CertificateRequest, previousDER []byte,
	oldSigner crypto.Signer, caID []byte, proofLimit, headerLimit int64,
	proofLifetime time.Duration,
) error {
	return c.FinalizeMTCLifecycleOrderWithLifetimeContext(context.Background(), endpoint,
		orderID, operation, csr, previousDER, oldSigner, caID, proofLimit, headerLimit, proofLifetime)
}

// FinalizeMTCLifecycleOrderWithLifetimeContext signs the lifecycle proof only
// for a live operation. Read the order to reconcile a lost finalize response.
func (c *ACMEClient) FinalizeMTCLifecycleOrderWithLifetimeContext(ctx context.Context,
	endpoint, orderID, operation string, csr *x509.CertificateRequest,
	previousDER []byte, oldSigner crypto.Signer, caID []byte,
	proofLimit, headerLimit int64, proofLifetime time.Duration,
) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if c == nil || c.dir == nil || c.kid == "" ||
		c.dir.Meta == nil || c.dir.Meta.BigfootMTCLifecycle == nil ||
		c.dir.Meta.BigfootMTCLifecycle.Version != 1 ||
		!sameACMEOrigin(endpoint, c.dir.NewAccount) ||
		(orderID == "") || (operation != "renew" && operation != "rekey") ||
		csr == nil || len(csr.Raw) == 0 || len(previousDER) == 0 ||
		oldSigner == nil || proofLimit <= 0 || headerLimit <= 0 ||
		proofLifetime < time.Second || proofLifetime%time.Second != 0 ||
		headerLimit > proofLimit {
		return errors.New("invalid MTC lifecycle client context")
	}
	var advertised bool
	for _, name := range c.dir.Meta.BigfootMTCLifecycle.Operations {
		if name == operation {
			advertised = true
		}
	}
	if !advertised {
		return errors.New("MTC lifecycle operation is not advertised")
	}
	accountID, provisionerID, err := mtcACMEAccountRouteIdentity(c)
	if err != nil {
		return err
	}
	orderRouteID, err := mtcACMEOrderRouteID(c, endpoint, orderID)
	if err != nil {
		return err
	}
	caIdentity, err := certificate.Name(caID)
	if err != nil {
		return err
	}
	canonical, err := acmeAPI.CanonicalMTCLifecycleRequest(csr.Raw,
		previousDER, operation)
	if err != nil {
		return err
	}
	subject, err := jose.SLHProofV1Subject(previousDER)
	if err != nil {
		return err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("MTC lifecycle proof nonce: %w", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	digest := sha256.Sum256(canonical)
	claims, err := json.Marshal(jose.SLHProofV1Claims{
		Version: 1, Issuer: provisionerID, Subject: subject,
		Audience: caIdentity, IssuedAt: now.Unix(),
		Expiry:    now.Add(proofLifetime).Unix(),
		ID:        base64.RawURLEncoding.EncodeToString(nonce[:]),
		Operation: operation, Method: http.MethodPost,
		Route: "acme/finalize-mtc/v1",
		Parameters: map[string]string{
			"accountID": accountID, "orderID": orderRouteID,
		},
		RequestSHA256: base64.RawURLEncoding.EncodeToString(digest[:]),
	})
	if err != nil {
		return err
	}
	proof, err := jose.SignMTCProofV1(claims, previousDER, oldSigner,
		proofLimit, headerLimit)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		CSR          string `json:"csr"`
		MTCLifecycle struct {
			Version             int    `json:"version"`
			Operation           string `json:"operation"`
			PreviousCertificate string `json:"previousCertificate"`
			Proof               string `json:"proof"`
		} `json:"mtcLifecycle"`
	}{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
		MTCLifecycle: struct {
			Version             int    `json:"version"`
			Operation           string `json:"operation"`
			PreviousCertificate string `json:"previousCertificate"`
			Proof               string `json:"proof"`
		}{
			Version: 1, Operation: operation,
			PreviousCertificate: base64.RawURLEncoding.EncodeToString(previousDER),
			Proof:               proof,
		},
	})
	if err != nil {
		return err
	}
	response, err := c.postMutationContext(ctx, payload, endpoint,
		"application/json", withKid(c))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return c.mtcFinalizeResult(response)
}

// The public ACME client represents an order ID by its Location URL. The
// server's proof contract uses the ID segment from that route. Accept the
// internal ID too for callers that obtained a durable order directly, but
// only when it identifies this exact finalize URL and provisioner route.
func mtcACMEOrderRouteID(c *ACMEClient, endpoint, orderID string) (string, error) {
	if c == nil || c.dir == nil ||
		!sameACMEOrigin(endpoint, c.dir.NewOrder) {
		return "", errors.New("MTC ACME finalize route is invalid")
	}
	finalizeURL, finalizeErr := url.Parse(endpoint)
	newOrderURL, orderErr := url.Parse(c.dir.NewOrder)
	if finalizeErr != nil || orderErr != nil ||
		finalizeURL.RawQuery != "" || finalizeURL.Fragment != "" ||
		finalizeURL.EscapedPath() != finalizeURL.Path ||
		!strings.HasSuffix(newOrderURL.Path, "/new-order") {
		return "", errors.New("MTC ACME finalize route is invalid")
	}
	base := strings.TrimSuffix(newOrderURL.Path, "/new-order")
	remainder, found := strings.CutPrefix(finalizeURL.Path, base+"/order/")
	if !found || !strings.HasSuffix(remainder, "/finalize") {
		return "", errors.New("MTC ACME finalize route is invalid")
	}
	id := strings.TrimSuffix(remainder, "/finalize")
	if id == "" || strings.Contains(id, "/") ||
		(orderID != id && orderID != strings.TrimSuffix(endpoint, "/finalize")) {
		return "", errors.New("MTC ACME order ID does not match finalize route")
	}
	return id, nil
}

// ACME omits account ID and provisioner ID from account JSON. Recover both
// only from the verified directory and account Location URLs, whose routing
// grammar is owned by this client. A mismatched origin or route fails closed.
func mtcACMEAccountRouteIdentity(c *ACMEClient) (string, string, error) {
	if c == nil || c.dir == nil || !sameACMEOrigin(c.kid,
		c.dir.NewAccount) {
		return "", "", errors.New("MTC ACME account location is invalid")
	}
	accountURL, accountErr := url.Parse(c.kid)
	newAccountURL, directoryErr := url.Parse(c.dir.NewAccount)
	if accountErr != nil || directoryErr != nil ||
		!strings.HasSuffix(newAccountURL.Path, "/new-account") {
		return "", "", errors.New("MTC ACME account route is invalid")
	}
	base := strings.TrimSuffix(newAccountURL.Path, "/new-account")
	const prefix = "/acme/"
	index := strings.LastIndex(base, prefix)
	if index < 0 || base[index+len(prefix):] == "" ||
		strings.Contains(base[index+len(prefix):], "/") {
		return "", "", errors.New("MTC ACME provisioner route is invalid")
	}
	accountID, found := strings.CutPrefix(accountURL.Path,
		base+"/account/")
	if !found || accountID == "" || strings.Contains(accountID, "/") {
		return "", "", errors.New("MTC ACME account ID is invalid")
	}
	return accountID, "acme/" + base[index+len(prefix):], nil
}
