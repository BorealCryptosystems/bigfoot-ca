// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// GenericACMERevocationClientConfig discovers an ACME directory for a
// certificate-key revocation without creating or selecting an ACME account.
// A nil RootCAs uses the system trust store. The caller owns ClientCertificate.
type GenericACMERevocationClientConfig struct {
	DirectoryURL      string
	AllowedOrigins    []string
	RootCAs           *x509.CertPool
	ClientCertificate *tls.Certificate
	Timeout           time.Duration
}

// ACMERevocationClient exposes only certificate-key revocation. Its private
// signing key is supplied per request and never retained by the client.
type ACMERevocationClient struct {
	client *ACMEClient
}

// RevocationEndpoint returns the exact approved revokeCert URL advertised by
// the directory. Callers can refuse an unavailable endpoint before storing an
// intent to send a signed mutation.
func (r *ACMERevocationClient) RevocationEndpoint() (string, error) {
	if r == nil || r.client == nil || r.client.dir == nil ||
		r.client.dir.RevokeCert == "" {
		return "", errors.New("ACME revocation endpoint is unavailable")
	}
	endpoint := r.client.dir.RevokeCert
	if err := r.client.validateResourceURL(endpoint); err != nil {
		return "", err
	}
	return endpoint, nil
}

func NewGenericACMERevocationClientWithContext(ctx context.Context,
	cfg GenericACMERevocationClientConfig,
) (*ACMERevocationClient, error) {
	client, err := newGenericACMEClientWithContext(ctx, GenericACMEClientConfig{
		DirectoryURL:      cfg.DirectoryURL,
		AllowedOrigins:    cfg.AllowedOrigins,
		RootCAs:           cfg.RootCAs,
		ClientCertificate: cfg.ClientCertificate,
		Timeout:           cfg.Timeout,
	}, true)
	if err != nil {
		return nil, err
	}
	return &ACMERevocationClient{client: client}, nil
}

// RevokeCertificateWithAccountKeyContext signs revokeCert with the selected
// account key and kid. The certificate's exact Raw DER and optional RFC 5280
// reason are sent. A response loss can mean revocation already occurred.
func (c *ACMEClient) RevokeCertificateWithAccountKeyContext(ctx context.Context,
	cert *x509.Certificate, reason *int,
) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if c == nil || c.Key == nil || c.kid == "" {
		return errors.New("ACME account is not selected for revocation")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return err
	}
	defer c.accountOperationMu.Unlock()
	payload, err := c.prepareRevocationPayload(cert, reason)
	if err != nil {
		return err
	}
	response, err := c.postWithAcceptContext(ctx, payload, c.dir.RevokeCert,
		"", withKid(c))
	return c.completeRevocationResponse(ctx, response, err)
}

// RevokeCertificateWithCertificateKeyContext signs revokeCert with the
// certificate's own private key and a JWK protected header, without kid.
// The key must match the parsed leaf's SubjectPublicKeyInfo exactly.
func (r *ACMERevocationClient) RevokeCertificateWithCertificateKeyContext(
	ctx context.Context, cert *x509.Certificate, key *jose.JSONWebKey,
	reason *int,
) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if r == nil || r.client == nil {
		return errors.New("ACME revocation client is unavailable")
	}
	if err := validateRevocationCertificateSigner(cert, key); err != nil {
		return err
	}
	client := r.client
	payload, err := client.prepareRevocationPayload(cert, reason)
	if err != nil {
		return err
	}
	public := key.Public()
	response, err := client.postWithSignerContext(ctx, payload,
		client.dir.RevokeCert, "", key, func(options *jose.SignerOptions) {
			options.WithHeader("jwk", public)
		})
	return client.completeRevocationResponse(ctx, response, err)
}

func validateRevocationCertificateSigner(cert *x509.Certificate,
	key *jose.JSONWebKey,
) error {
	if cert == nil || len(cert.Raw) == 0 || len(cert.Raw) > maxGenericACMECertDERBytes ||
		key == nil || !key.Valid() || key.IsPublic() {
		return errors.New("ACME revocation certificate or private key is invalid")
	}
	parsed, err := x509.ParseCertificate(cert.Raw)
	if err != nil {
		return errors.New("ACME revocation certificate is invalid")
	}
	signer, ok := key.Key.(crypto.Signer)
	if !ok {
		return errors.New("ACME revocation key cannot sign")
	}
	publicDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(publicDER, parsed.RawSubjectPublicKeyInfo) {
		return errors.New("ACME revocation key does not match certificate")
	}
	if key.Algorithm == "" {
		return errors.New("ACME revocation key algorithm is missing")
	}
	_, err = jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(key.Algorithm),
		Key:       key.Key,
	}, nil)
	if err != nil {
		return errors.New("ACME revocation key algorithm is unsupported")
	}
	return nil
}

func (c *ACMEClient) prepareRevocationPayload(cert *x509.Certificate,
	reason *int,
) ([]byte, error) {
	if c == nil || c.dir == nil || c.dir.RevokeCert == "" ||
		cert == nil || len(cert.Raw) == 0 || len(cert.Raw) > maxGenericACMECertDERBytes ||
		!validACMERevocationReason(reason) {
		return nil, errors.New("certificate, reason or ACME revocation endpoint is invalid")
	}
	parsed, err := x509.ParseCertificate(cert.Raw)
	if err != nil || !bytes.Equal(parsed.Raw, cert.Raw) {
		return nil, errors.New("ACME revocation certificate DER is invalid")
	}
	if err := c.validateResourceURL(c.dir.RevokeCert); err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason,omitempty"`
	}{
		Certificate: base64.RawURLEncoding.EncodeToString(cert.Raw),
		Reason:      reason,
	})
}

func validACMERevocationReason(reason *int) bool {
	return reason == nil || *reason >= 0 && *reason <= 10 && *reason != 7
}

func (c *ACMEClient) completeRevocationResponse(ctx context.Context,
	response *http.Response, requestErr error,
) error {
	if requestErr != nil {
		return requestErr
	}
	if response == nil || response.Body == nil {
		return &ACMEMutationOutcomeUncertainError{}
	}
	defer response.Body.Close()
	if err := ctx.Err(); err != nil {
		return &ACMEMutationOutcomeUncertainError{cause: err}
	}
	if response.StatusCode >= http.StatusBadRequest {
		return c.readACMEMutationProblemResponse(response)
	}
	if response.StatusCode != http.StatusOK {
		return &ACMEMutationOutcomeUncertainError{}
	}
	return nil
}
