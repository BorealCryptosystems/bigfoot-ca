//go:build go1.27

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// All components are real. Distribution reads the scoped publisher's local
// store at one fixed location; this fixture does not qualify HTTP CRL serving.
func purgeIssuerRuntime(t *testing.T) (*authority.IssuerRuntime, registry.Assignment, *registry.Store) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Purge test issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	_, algorithm, err := decision.ParseSingleSigner(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	dir := t.TempDir()
	file := filepath.Join(dir, "issuer.pem")
	password := []byte(rand.Text())
	t.Cleanup(func() { clear(password) })
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(password), pemutil.ToFile(file, 0600))
	require.NoError(t, err)
	source := issuers.Local(algorithm, file, password)
	home := filepath.Join(dir, "registry")
	pin := sha256.Sum256(raw)
	site, err := registry.Begin(home, registry.Bolt, source.Reference(), pin)
	require.NoError(t, err)
	csr, err := source.CreateCSR(cert.RawSubject, cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	config, err := registry.Resume(home, site, csr, source.CheckPossession)
	require.NoError(t, err)
	store, err := registry.Open(home, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, store.PinAnchor(raw, pin, now))
	path, err := store.RegisterPath(uuid.New(), source.Reference(), pin, nil, now)
	require.NoError(t, err)
	const location = "https://purge.example.test/crl/current"
	scope, err := store.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: location})
	require.NoError(t, err)
	guard, err := registry.NewGuard([]*registry.Store{store}, 300*time.Second, 32)
	require.NoError(t, err)
	runtime, err := authority.NewIssuerRuntime(store, guard, time.Hour,
		func(lists *authority.ScopedLists, locations []string) (authority.ReadList, error) {
			for _, got := range locations {
				if got != location {
					return nil, registry.ErrConflict
				}
			}
			return func(ctx context.Context, got string) ([]byte, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if got != location {
					return nil, registry.ErrConflict
				}
				return lists.Distribution(got)
			}, nil
		})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, runtime.Close()) })
	handle, err := issuers.Open(store, path, source, now)
	require.NoError(t, err)
	roles := []identity.PublicKey{}
	catalog, err := issuers.NewCatalog([]*issuers.Handle{handle}, roles, 16)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, catalog.Close()) })
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	policies := authority.IssuerPolicies{
		LifetimeSeconds: 3600,
		Publication: []authority.ListPolicy{{
			Scope: scope,
			Policy: decision.Policy{
				Scope:  decision.Scope{Generation: path.Generation, Protocol: decision.Publisher, Provisioner: "crl", Population: "all", Signer: algorithm},
				Issuer: decision.Rights{PublishCRL: decision.Allow}, CRLSigning: decision.Permitted,
			},
		}},
		Certificates: []decision.Policy{{
			Scope: decision.Scope{
				Generation: path.Generation, Protocol: decision.ACME, Provisioner: "acme/test", Population: "all", Signer: algorithm,
				Subject: decision.Profile{Algorithm: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, Usage: x509.KeyUsageDigitalSignature, Extended: mask},
			},
			Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted,
		}},
	}
	// The active issuance scope must retain an executable revocation path.
	// Recovery uses the same real runtime admission as ordinary issuance.
	policies.Revocation = []authority.RevocationGrant{{
		Token: true, Self: true,
		Policy: decision.Policy{Scope: policies.Certificates[0].Scope, Global: decision.Rights{Revoke: decision.Allow}},
	}}
	policy, err := policies.Digest(now)
	require.NoError(t, err)
	head, err := store.CurrentRevision()
	require.NoError(t, err)
	approval := sha256.Sum256([]byte(uuid.NewString()))
	proposal := registry.Proposal{
		Expected: head.Number, Authority: store.AuthorityID(), Epoch: store.Epoch(), Policy: policy, Approval: approval,
		Participants: []uuid.UUID{site.Domain},
		Spec: registry.RevisionSpec{
			Issuers:  []registry.IssuerSpec{{Path: path, Profile: algorithm, KeyRef: source.Reference(), State: decision.Active, CRLScope: scope}},
			Bindings: []registry.IssuerBinding{{Protocol: registry.ACME, Provisioner: "acme/test", Fixed: path.Generation}},
		},
	}
	candidate, err := store.PrepareRevision(proposal, now)
	require.NoError(t, err)
	prepared := authority.IssuerCandidate{
		Keys: catalog, Policies: policies,
		Activation: registry.Activation{Candidate: candidate, Expected: head, Epoch: proposal.Epoch, Authority: proposal.Authority, Policy: policy, Approval: approval, OtherRoles: roles},
	}
	permit := authority.RevisionPermit{Action: authority.PublishCandidate, Approval: approval, Candidate: candidate, Expected: head, Epoch: proposal.Epoch}
	require.NoError(t, runtime.Prepublish(t.Context(), permit, prepared, scope))
	permit.Action = authority.ChangeRevision
	status, err := runtime.Activate(t.Context(), permit, prepared)
	require.NoError(t, err)
	return runtime, registry.Assignment{
		Authority: store.AuthorityID(), Epoch: store.Epoch(), Revision: status.Revision, Path: path, Policy: policy,
	}, store
}
