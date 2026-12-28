// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type mtcPeerRegistry struct {
	store  *registry.Store
	config registry.Config
	home   string
	source issuers.Source
	key    *ecdsa.PrivateKey
	root   *x509.Certificate
	path   registry.Path
}

func newMTCPeerRegistry(t *testing.T) mtcPeerRegistry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Independent X509 anchor"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	dir := t.TempDir()
	path := filepath.Join(dir, "issuer.key")
	password := []byte(rand.Text())
	t.Cleanup(func() { clear(password) })
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(password), pemutil.ToFile(path, 0600))
	require.NoError(t, err)
	source := issuers.Local(decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, path, password)
	home := filepath.Join(dir, "registry")
	pin := sha256.Sum256(raw)
	site, err := registry.Begin(home, registry.Bolt, source.Reference(), pin)
	require.NoError(t, err)
	csr, err := source.CreateCSR(root.RawSubject, root.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	cfg, err := registry.Resume(home, site, csr, source.CheckPossession)
	require.NoError(t, err)
	store, err := registry.Open(home, cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := store.Close(); err != nil && !errors.Is(err, registry.ErrClosed) {
			t.Error(err)
		}
	})
	require.NoError(t, store.PinAnchor(raw, pin, now))
	registered, err := store.RegisterPath(uuid.New(), source.Reference(), pin, nil, now)
	require.NoError(t, err)
	return mtcPeerRegistry{
		store:  store,
		config: cfg,
		home:   home,
		source: source,
		key:    key,
		root:   root,
		path:   registered,
	}
}

func (f mtcPeerRegistry) certificate(t *testing.T, key identity.PublicKey, paired bool) []byte {
	t.Helper()
	public, err := x509.ParsePKIXPublicKey(key.RawDER())
	require.NoError(t, err)
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Candidate signing authority"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(30 * time.Minute),
	}
	if !paired {
		raw, err := x509.CreateCertificate(rand.Reader, template, f.root, public, f.key)
		require.NoError(t, err)
		return raw
	}
	pq, ok := public.(*mldsa.PublicKey)
	require.True(t, ok)
	traditional, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pair, err := composite.ParsePublicKey(composite.MLDSA44Ed25519, append(pq.Bytes(), traditional...))
	require.NoError(t, err)
	raw, err := composite.CreateCompositeSubjectCertificate(template, f.root.Raw, pair, f.key,
		composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
	require.NoError(t, err)
	return raw
}

func (f mtcPeerRegistry) register(raw []byte) error {
	_, err := f.store.RegisterPath(uuid.New(), sha256.Sum256(raw), sha256.Sum256(f.root.Raw), [][]byte{raw}, time.Now())
	return err
}

func withRealMTCParticipant(t *testing.T, check func(*testing.T, *CA, registry.MTCParticipant, registry.MTCIdentity)) {
	t.Helper()
	withRealMTCParticipantDriver(t, "bbolt", check)
}

func withRealMTCParticipantDriver(t *testing.T, driver string, check func(*testing.T, *CA, registry.MTCParticipant, registry.MTCIdentity)) {
	t.Helper()
	runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
		cfg.DB.Type = driver
		cfg.MTC.ViewStore.Type = driver
		cfg.MTC.Lifecycle.StateStore.Type = driver
		cfg.MTC.Lifecycle.AnchorStore.Type = driver
		cfg.CRL = &config.CRLConfig{
			Enabled:       true,
			CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
		}
	}, func(t *testing.T, ca *CA, err error, _ *config.Config, _ mtcOptions, _ []net.Listener) {
		require.NoError(t, err)
		participant, err := ca.MTCParticipant()
		require.NoError(t, err)
		id, err := participant.MTCIdentity()
		require.NoError(t, err)
		require.NotEqual(t, uuid.Nil, id.Domain)
		require.NotEqual(t, uuid.Nil, id.Authority)
		check(t, ca, participant, id)
	})
}

func TestMTCParticipantLocalDrivers(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			withRealMTCParticipantDriver(t, driver, func(t *testing.T, ca *CA, participant registry.MTCParticipant, id registry.MTCIdentity) {
				f := newMTCPeerRegistry(t)
				g, err := registry.NewGuardWithMTC([]*registry.Store{f.store}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
				require.NoError(t, err)
				a := f.activate(t, g, id)
				require.NoError(t, g.CheckCurrent(t.Context(), f.store, a))
				require.NoError(t, ca.Stop())
				_, err = participant.MTCIdentity()
				require.Error(t, err)
			})
		})
	}
}

func TestMTCGuardSeparatesActualJournalRoles(t *testing.T) {
	withRealMTCParticipant(t, func(t *testing.T, _ *CA, participant registry.MTCParticipant, id registry.MTCIdentity) {
		for _, role := range []struct {
			name string
			key  identity.PublicKey
		}{
			{name: "CA", key: id.CA},
			{name: "mirror", key: id.Mirror},
		} {
			for _, paired := range []bool{false, true} {
				for _, mtcFirst := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/composite-%t/mtc-first-%t", role.name, paired, mtcFirst), func(t *testing.T) {
						f := newMTCPeerRegistry(t)
						raw := f.certificate(t, role.key, paired)
						if !mtcFirst {
							require.NoError(t, f.register(raw))
						}
						g, err := registry.NewGuardWithMTC([]*registry.Store{f.store}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
						if !mtcFirst {
							require.ErrorIs(t, err, registry.ErrConflict)
							require.Nil(t, g)
							return
						}
						require.NoError(t, err)
						require.ErrorIs(t, f.store.CheckNonCAKey(role.key), registry.ErrConflict)
						require.ErrorIs(t, f.register(raw), registry.ErrConflict)
						require.NoError(t, f.store.Close())
						reopened, err := registry.Open(f.home, f.config)
						require.NoError(t, err)
						defer func() { require.NoError(t, reopened.Close()) }()
						_, err = registry.NewGuard([]*registry.Store{reopened}, 300*time.Second, 16)
						require.ErrorIs(t, err, registry.ErrConflict, "the MTC participant cannot be omitted")
						_, err = registry.NewGuardWithMTC([]*registry.Store{reopened}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
						require.NoError(t, err)
						f.store = reopened
						require.ErrorIs(t, f.register(raw), registry.ErrConflict)
					})
				}
			}
		}
	})
}

func TestMTCGuardConcurrentRegistration(t *testing.T) {
	withRealMTCParticipant(t, func(t *testing.T, _ *CA, participant registry.MTCParticipant, id registry.MTCIdentity) {
		for i := 0; i < 8; i++ {
			f := newMTCPeerRegistry(t)
			raw := f.certificate(t, id.CA, i%2 == 0)
			start := make(chan struct{})
			results := make(chan error, 2)
			go func() {
				<-start
				_, err := registry.NewGuardWithMTC([]*registry.Store{f.store}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
				results <- err
			}()
			go func() {
				<-start
				results <- f.register(raw)
			}()
			close(start)
			first, second := <-results, <-results
			if first != nil {
				first, second = second, first
			}
			require.NoError(t, first)
			require.ErrorIs(t, second, registry.ErrConflict)
		}
	})
}
