// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// Hold the native signature until the other request returns. The losing
// reservation must fail even when the winning certificate is not published yet.
type collisionSigner struct {
	crypto.Signer
	calls   atomic.Int32
	release <-chan struct{}
}

func (s *collisionSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.release != nil && s.calls.Add(1) == 1 {
		<-s.release
	}
	return s.Signer.Sign(random, digest, opts)
}

type serialAttempt struct {
	id        string
	tokenHash string
	digest    string
	module    string
	csr       *x509.CertificateRequest
	submit    func() (*Receipt, int, error)
}

// Both callers pass the production grant, JWS, CSR and provisioner checks.
// Only the generated serial is fixed, after authorization.
func prepareSerialAttempt(t *testing.T, s *Service, peer *x509.Certificate,
	secret ed25519.PrivateKey, scope Scope, module string, serial *big.Int,
) serialAttempt {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	dns := module + ".example.test"
	raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: dns},
		DNSNames: []string{dns},
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(raw)
	require.NoError(t, err)
	req := Request{
		Action: "ISSUE",
		Module: module,
		CSR:    encoding.EncodeToString(raw),
	}
	require.Equal(t, scope.Owner, s.grant(Fingerprint(peer.Raw), module, req.Action))
	id := randomID()
	digest, err := scope.Digest(id, req)
	require.NoError(t, err)
	now := time.Now().Unix()
	claims := authorization{
		Issuer:   scope.Provisioner,
		Subject:  dns,
		Audience: []string{s.cfg.Origin + SignPath},
		Issued:   now - 1,
		Start:    now - 1,
		End:      now + 90,
		Token:    randomID(),
		ID:       id,
		Owner:    scope.Owner,
		Digest:   digest,
		SANs:     csr.DNSNames,
		Confirmation: &struct {
			Fingerprint string `json:"x5rt#S256"`
		}{Fingerprint: Fingerprint(raw)},
	}
	hdr, err := json.Marshal(header{
		Algorithm: "EdDSA",
		Key:       s.cfg.Key.ID,
		Type:      "JWT",
	})
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	part := encoding.EncodeToString(hdr) + "." + encoding.EncodeToString(payload)
	token := part + "." + encoding.EncodeToString(ed25519.Sign(secret, []byte(part)))
	ctx := t.Context()
	verified, opts, err := s.authorize(ctx, token, SignPath, req, scope.Owner, id, digest)
	require.NoError(t, err)
	prepared, err := s.auth.PreparePreauthorizedSign()
	require.NoError(t, err)
	issuer := prepared.IssuerFingerprint()
	require.Equal(t, scope.Issuer, encoding.EncodeToString(issuer[:]))
	return serialAttempt{
		id:        id,
		tokenHash: Fingerprint([]byte(verified.Token)),
		digest:    digest,
		module:    module,
		csr:       csr,
		submit: func() (*Receipt, int, error) {
			return s.submitWithSerial(ctx, peer, prepared, scope, req, verified, opts, new(big.Int).Set(serial))
		},
	}
}

func TestRASerialCollision(t *testing.T) {
	dir := ratest.Directory(t)
	initial, err := config.LoadConfiguration("../ca/testdata/ca.json")
	require.NoError(t, err)
	issuer, err := pemutil.ReadCertificate(initial.IntermediateCert)
	require.NoError(t, err)
	key, err := pemutil.Read(initial.IntermediateKey, pemutil.WithPassword([]byte(initial.Password)))
	require.NoError(t, err)
	signer := &collisionSigner{Signer: key.(crypto.Signer)}
	peerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	peerDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "RA peer"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuer, &peerKey.PublicKey, signer.Signer)
	require.NoError(t, err)
	peer, err := x509.ParseCertificate(peerDER)
	require.NoError(t, err)
	require.NoError(t, peer.CheckSignatureFrom(issuer))
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	proof := recoveryProof{
		Identity: uuid.NewString(),
		Peer:     Fingerprint(peerDER),
		Key: config.RAPublicKey{
			Type:      "OKP",
			Curve:     "Ed25519",
			ID:        "verifier",
			Algorithm: "EdDSA",
			X:         encoding.EncodeToString(public),
		},
	}
	// The interruption fixture provisions a fresh SQL schema only in its
	// initializer. No subprocess or simulated driver is involved here.
	t.Setenv("BIGFOOT_RA_INTERRUPTION_CHILD", "yes")
	cfg := proof.config(t, dir)
	t.Setenv("BIGFOOT_RA_INTERRUPTION_CHILD", "no")
	other := cfg.RAOperations.Grants[0]
	other.Module = "second"
	cfg.RAOperations.Grants = append(cfg.RAOperations.Grants, other)
	require.NoError(t, cfg.Validate())
	raw, err := db.New(cfg.DB)
	require.NoError(t, err)
	store := raw.(*db.DB)
	shutdown := store.Shutdown
	t.Cleanup(func() {
		if shutdown != nil {
			require.NoError(t, shutdown())
		}
	})
	require.NoError(t, store.CreateTable(table))
	require.NoError(t, store.Set(table, roleKey, []byte("before")))
	require.NoError(t, Initialize(store, cfg, []byte("before"), []byte("active")))
	require.NoError(t, store.StoreCertificate(peer))
	auth, err := authority.New(cfg, authority.WithDatabase(store), authority.WithX509Signer(issuer, signer))
	require.NoError(t, err)
	shutdown = auth.Shutdown
	s, err := New(auth, cfg)
	require.NoError(t, err)
	scope := Scope{
		Authority:   proof.Identity,
		Owner:       other.Owner,
		Provisioner: cfg.RAOperations.Provisioner,
		Profile:     "classic",
		Issuer:      Fingerprint(issuer.Raw),
	}
	prepared, err := auth.PreparePreauthorizedSign()
	require.NoError(t, err)
	for _, bad := range []string{"", "ML-KEM-512", "id-MLDSA44-Ed25519-SHA512"} {
		foreign := scope
		foreign.Profile = bad
		_, _, err := s.submitWithSerial(t.Context(), peer, prepared, foreign, Request{Action: "ISSUE"}, &authorization{}, nil, big.NewInt(2))
		require.ErrorIs(t, err, errDenied)
	}
	serial := big.NewInt(2)
	attempts := []serialAttempt{
		prepareSerialAttempt(t, s, peer, secret, scope, cfg.RAOperations.Grants[0].Module, serial),
		prepareSerialAttempt(t, s, peer, secret, scope, other.Module, serial),
	}
	require.NotEqual(t, attempts[0].id, attempts[1].id)
	require.NotEqual(t, attempts[0].module, attempts[1].module)
	require.NotEqual(t, attempts[0].csr.RawSubjectPublicKeyInfo, attempts[1].csr.RawSubjectPublicKeyInfo)

	type outcome struct {
		attempt serialAttempt
		receipt *Receipt
		status  int
		err     error
	}
	var ready sync.WaitGroup
	ready.Add(len(attempts))
	start := make(chan struct{})
	release := make(chan struct{})
	signer.release = release
	done := make(chan outcome, len(attempts))
	for _, op := range attempts {
		go func() {
			ready.Done()
			<-start
			receipt, status, err := op.submit()
			done <- outcome{
				attempt: op,
				receipt: receipt,
				status:  status,
				err:     err,
			}
		}()
	}
	ready.Wait()
	close(start)
	lost := <-done
	close(release)
	won := <-done
	require.ErrorIs(t, lost.err, errConflict)
	require.Nil(t, lost.receipt)
	require.NoError(t, won.err)
	require.Equal(t, http.StatusCreated, won.status)
	require.NotNil(t, won.receipt)
	require.Equal(t, int32(1), signer.calls.Load())

	check := func(j *journal) {
		t.Helper()
		require.NoError(t, j.audit())
		_, err := j.read(lost.attempt.id)
		require.ErrorIs(t, err, errUnknown)
		_, err = j.store.GetBounded(table, used(lost.attempt.tokenHash), 128)
		require.True(t, database.IsErrNotFound(err), "losing token was consumed")
		rec, err := j.read(won.attempt.id)
		require.NoError(t, err)
		require.Equal(t, complete, rec.Phase)
		require.NoError(t, j.verifyEvidence(rec))
		r := rec.Receipt
		require.Equal(t, *won.receipt, r)
		require.Equal(t, "ISSUED", r.State)
		require.Equal(t, scope.Issuer, r.Issuer)
		require.Equal(t, serial.String(), r.Serial)
		require.Equal(t, won.attempt.id, r.ID)
		require.Equal(t, won.attempt.module, r.Module)
		require.Equal(t, won.attempt.digest, r.Digest)
		require.Equal(t, Fingerprint(won.attempt.csr.Raw), r.CSR)
		ownerID, err := j.store.GetBounded(table, owner(r.Serial), 128)
		require.NoError(t, err)
		require.Equal(t, won.attempt.id, string(ownerID))
		rows, err := j.store.List(certificates)
		require.NoError(t, err)
		require.Len(t, rows, 2) // the RA peer and the winning leaf
		der, err := j.store.GetBounded(certificates, []byte(r.Serial), MaxReceipt)
		require.NoError(t, err)
		leaf, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		require.NoError(t, leaf.CheckSignatureFrom(issuer))
		require.Equal(t, serial, leaf.SerialNumber)
		require.True(t, bytes.Equal(won.attempt.csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo))
		require.Equal(t, won.attempt.csr.DNSNames, leaf.DNSNames)
		require.Equal(t, int32(1), signer.calls.Load())
	}
	check(&s.journal)
	err = shutdown()
	shutdown = nil
	require.NoError(t, err)
	reopened, err := db.OpenForRole(cfg.DB)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Shutdown()) })
	check(&journal{
		store:    reopened,
		cfg:      cfg.RAOperations,
		identity: proof.Identity,
		role:     []byte("active"),
		local:    cfg.DB.Type == "bbolt",
	})
}
