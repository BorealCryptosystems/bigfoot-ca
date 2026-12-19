// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/scep"
)

type clientRevocationChecker interface {
	IsRevoked(string) (bool, error)
}

type boundedClientRevocationChecker struct {
	store *db.DB
}

func (checker boundedClientRevocationChecker) IsRevoked(serial string) (bool, error) {
	return checker.store.IsClientCertificateRevoked(serial)
}

// Strict mTLS cannot rely on SimpleDB: its IsRevoked method always reports
// false. Unknown injected adapters have no verified revocation capability.
func validateStrictClientRevocationStore(store db.AuthDB) (*db.DB, error) {
	revocation, ok := store.(*db.DB)
	if !ok || !revocation.CanCheckClientRevocation() {
		return nil, errors.New("strict HTTPS client authentication requires a durable revocation store")
	}
	return revocation, nil
}

// requireIssuedTLSClient refuses a trusted TLS leaf unless the CA's own
// certificate table contains exactly the same certificate. The liveness
// exception is enforced by the outer listener gate before this handler.
func requireIssuedTLSClient(store *db.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if store == nil || !currentVerifiedTLSClient(r) {
			http.Error(w, "client certificate refused", http.StatusForbidden)
			return
		}
		matched, err := store.HasExactIssuedClientCertificate(r.TLS.PeerCertificates[0])
		if err != nil || !matched {
			http.Error(w, "client certificate refused", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// validateStrictSCEPHTTP checks the loaded SCEP service as well as the
// configuration. Provisioners loaded from the admin database are not in the
// static configuration checked before authority initialization.
func validateStrictSCEPHTTP(cfg *config.Config, service *scep.Authority) error {
	if cfg.RequireClientCertificate && cfg.InsecureAddress != "" && service != nil {
		return errors.New("strict HTTPS client authentication cannot serve SCEP over HTTP")
	}
	return nil
}

// configureStrictClientAuth applies the classical CA's roots to each
// HTTPS listener. The outbound TLS configuration is not changed.
func configureStrictClientAuth(server *tls.Config, roots []*x509.Certificate) error {
	if server == nil ||
		(len(server.Certificates) == 0 && server.GetCertificate == nil) ||
		server.GetConfigForClient != nil {
		return errors.New("strict HTTPS client authentication requires a fixed TLS server identity")
	}
	if len(roots) == 0 {
		return errors.New("strict HTTPS client authentication requires client trust roots")
	}
	pool := x509.NewCertPool()
	for _, root := range roots {
		if root == nil || !root.IsCA || !root.BasicConstraintsValid {
			return errors.New("strict HTTPS client authentication has an invalid client trust root")
		}
		pool.AddCert(root)
	}
	server.ClientAuth = tls.RequireAndVerifyClientCert
	server.ClientCAs = pool
	return nil
}

// requireUnrevokedTLSClient checks revocation for each HTTP request, including
// requests sent over an existing or resumed TLS connection.
func requireUnrevokedTLSClient(checker clientRevocationChecker, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if checker == nil || !currentVerifiedTLSClient(r) ||
			r.TLS.PeerCertificates[0].SerialNumber == nil {
			http.Error(w, "client certificate refused", http.StatusForbidden)
			return
		}
		revoked, err := checker.IsRevoked(r.TLS.PeerCertificates[0].SerialNumber.String())
		if err != nil || revoked {
			http.Error(w, "client certificate refused", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// A TLS connection can remain open after the certificate has expired. Its
// verified chain reflects the handshake, so check the leaf time on every
// request as well as at the handshake.
func currentVerifiedTLSClient(r *http.Request) bool {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0] == nil {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	now := time.Now()
	return !now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter)
}
