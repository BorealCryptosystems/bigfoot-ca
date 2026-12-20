// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/minica"
	"github.com/stretchr/testify/require"
)

func verifiedClientState(t *testing.T) *tls.ConnectionState {
	t.Helper()
	ca, err := minica.New()
	require.NoError(t, err)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	leaf, err := ca.Sign(&x509.Certificate{
		PublicKey:   publicKey,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca.Root)
	intermediates.AddCert(ca.Intermediate)
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)
	return &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf, ca.Intermediate},
		VerifiedChains:   chains,
	}
}

type authorityWithRegister struct {
	Authority
	store db.AuthDB
}

func (a authorityWithRegister) GetDatabase() db.AuthDB {
	return a.store
}

func withIssuedClient(t *testing.T, a Authority, client *x509.Certificate) Authority {
	t.Helper()
	store, err := db.New(&db.Config{
		Type:       "bbolt",
		DataSource: filepath.Join(t.TempDir(), "issued.db"),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Errorf("close issuance register: %v", err)
		}
	})
	require.NoError(t, store.(*db.DB).StoreCertificate(client))
	return authorityWithRegister{Authority: a, store: store}
}
