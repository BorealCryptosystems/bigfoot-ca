// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// verifiedTLSPeer returns the leaf authenticated by the TLS handshake.
// A supplied TLS configuration may request a client certificate without
// verifying it, so PeerCertificates alone cannot authorize an API operation.
func verifiedTLSPeer(r *http.Request) (*x509.Certificate, error) {
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 ||
		r.TLS.PeerCertificates[0] == nil ||
		len(r.TLS.PeerCertificates[0].Raw) == 0 ||
		len(r.TLS.VerifiedChains) == 0 ||
		len(r.TLS.VerifiedChains[0]) == 0 ||
		r.TLS.VerifiedChains[0][0] == nil ||
		!bytes.Equal(r.TLS.VerifiedChains[0][0].Raw,
			r.TLS.PeerCertificates[0].Raw) {
		return nil, errors.New("client certificate was not verified by TLS")
	}
	peer := r.TLS.PeerCertificates[0]
	now := time.Now()
	if now.Before(peer.NotBefore) || !now.Before(peer.NotAfter) {
		return nil, errors.New("client certificate is not currently valid")
	}
	return peer, nil
}

// requireLocalIssuedTLSPeer binds possession of a verified TLS leaf to the
// authority's exact local issuance register before a certificate mutation.
// A linked authority without that record must use an explicit token flow.
func requireLocalIssuedTLSPeer(a Authority, peer *x509.Certificate) error {
	owner, ok := a.(interface{ GetDatabase() db.AuthDB })
	if !ok {
		return errors.New("local certificate issuance register is unavailable")
	}
	store, ok := owner.GetDatabase().(*db.DB)
	if !ok {
		return errors.New("local certificate issuance register is unavailable")
	}
	matched, err := store.HasExactIssuedClientCertificate(peer)
	if err != nil || !matched {
		return errors.New("client certificate is not recorded by this authority")
	}
	return nil
}

func requireOptionalLocalIdentityPeer(a Authority, r *http.Request) error {
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	peer, err := verifiedTLSPeer(r)
	if err != nil {
		return err
	}
	return requireLocalIssuedTLSPeer(a, peer)
}
