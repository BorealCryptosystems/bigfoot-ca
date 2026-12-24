// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

const (
	maxGenericACMEURLBytes     = 2048
	maxGenericACMEOrigins      = 16
	maxGenericACMERequestTime  = 10 * time.Minute
	maxGenericACMEClientChain  = 10
	maxGenericACMECertDERBytes = 1 << 20
	maxGenericACMENonceBytes   = 1024
)

// GenericACMEClientConfig selects an RFC 8555 directory without registering
// an account. The caller owns AccountKey and ClientCertificate and must not
// mutate them while the client is active. A nil RootCAs uses the system roots.
type GenericACMEClientConfig struct {
	DirectoryURL              string
	AccountKey                *jose.JSONWebKey
	AllowedOrigins            []string
	RootCAs                   *x509.CertPool
	ClientCertificate         *tls.Certificate
	Timeout                   time.Duration
	AllowMissingAccountOrders bool
}

// NewGenericACMEClient discovers an HTTPS ACME directory. Account creation
// and recovery are explicit later operations; no local default TLS identity
// is presented unless ClientCertificate is provided. The transport connects
// directly and does not use ambient HTTP proxy settings.
func NewGenericACMEClient(cfg GenericACMEClientConfig) (*ACMEClient, error) {
	return NewGenericACMEClientWithContext(context.Background(), cfg)
}

// NewGenericACMEClientWithContext discovers the directory with a cancelable request.
func NewGenericACMEClientWithContext(ctx context.Context, cfg GenericACMEClientConfig) (*ACMEClient, error) {
	return newGenericACMEClientWithContext(ctx, cfg, false)
}

func newGenericACMEClientWithContext(ctx context.Context, cfg GenericACMEClientConfig,
	keylessRevocation bool,
) (*ACMEClient, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if len(cfg.DirectoryURL) == 0 || len(cfg.DirectoryURL) > maxGenericACMEURLBytes ||
		len(cfg.AllowedOrigins) > maxGenericACMEOrigins {
		return nil, errors.New("generic ACME directory or origin limit exceeded")
	}
	if !validACMEDirectorySyntax(cfg.DirectoryURL) {
		return nil, errors.New("generic ACME directory must be an HTTPS URL")
	}
	if cfg.Timeout <= 0 || cfg.Timeout > maxGenericACMERequestTime {
		return nil, errors.New("generic ACME request timeout is invalid")
	}
	if !keylessRevocation {
		if err := validateACMEAccountPrivateKey(cfg.AccountKey); err != nil {
			return nil, err
		}
	} else if cfg.AccountKey != nil {
		return nil, errors.New("keyless revocation client cannot select an account key")
	}
	origins, err := validateACMEAllowedOrigins(cfg.AllowedOrigins)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if cfg.RootCAs != nil {
		transport.TLSClientConfig.RootCAs = cfg.RootCAs.Clone()
	}
	options := []ClientOption{
		WithNoDefaultIdentity(),
		WithTransport(transport),
		WithTimeout(cfg.Timeout),
	}
	if cfg.ClientCertificate != nil {
		if err := validateACMEClientCertificate(cfg.ClientCertificate); err != nil {
			return nil, err
		}
		options = append(options, WithTransportIdentity(cfg.DirectoryURL, *cfg.ClientCertificate))
	}
	client, err := newACMEClientWithKeyModeContextAllowKeyless(ctx, cfg.DirectoryURL,
		cfg.AccountKey, true, keylessRevocation, options...)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	client.allowedOrigins = origins
	client.strictResources = true
	client.allowMissingAccountOrders = cfg.AllowMissingAccountOrders
	return client, nil
}

func validateACMEAllowedOrigins(values []string) ([]string, error) {
	if len(values) > maxGenericACMEOrigins {
		return nil, errors.New("too many additional ACME origins")
	}
	origins := make([]string, 0, len(values))
	for _, value := range values {
		if len(value) == 0 || len(value) > maxGenericACMEURLBytes ||
			!isPrintableASCIIACMEURL(value) {
			return nil, errors.New("invalid additional ACME origin")
		}
		origin, err := url.Parse(value)
		if err != nil || !validACMEURL(origin) || origin.Scheme != "https" ||
			origin.Hostname() == "" ||
			origin.String() != value || !isPrintableASCIIACMEURL(origin.Host) ||
			strings.HasSuffix(origin.Host, ":") || strings.Contains(origin.Host, "%") ||
			(origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" ||
			origin.ForceQuery || acmeURLPort(origin) == 0 {
			return nil, errors.New("invalid additional ACME origin")
		}
		origins = append(origins, value)
	}
	return origins, nil
}

func validateACMEClientCertificate(identity *tls.Certificate) error {
	if identity == nil || len(identity.Certificate) == 0 || identity.PrivateKey == nil {
		return errors.New("ACME TLS client certificate and key are required together")
	}
	if len(identity.Certificate) > maxGenericACMEClientChain {
		return errors.New("ACME TLS client certificate chain is too long")
	}
	for _, encoded := range identity.Certificate {
		if len(encoded) == 0 || len(encoded) > maxGenericACMECertDERBytes {
			return errors.New("ACME TLS client certificate size is invalid")
		}
	}
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		return errors.New("invalid ACME TLS client certificate")
	}
	signer, ok := identity.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("ACME TLS client key cannot sign")
	}
	certificateKey, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return errors.New("invalid ACME TLS client certificate key")
	}
	privateKey, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(certificateKey, privateKey) {
		return errors.New("ACME TLS client key does not match certificate")
	}
	return nil
}
