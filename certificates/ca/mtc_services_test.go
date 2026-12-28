// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type caTestGuard struct{ store *guard.Store }

func (g caTestGuard) Reserve(_ context.Context, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
) (guard.Reservation, error) {
	return g.store.Reserve(id, candidate, proof)
}

func (g caTestGuard) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return g.store.Lookup(id)
}

func (g caTestGuard) Latest(context.Context) (guard.Reservation, bool, error) {
	return g.store.Latest()
}

func (g caTestGuard) Confirm(_ context.Context, id [32]byte) error {
	return g.store.Confirm(id)
}

type caTestMirror struct{ replica *mirror.Replica }

func (m caTestMirror) State(context.Context) (checkpoint.State, error) {
	return m.replica.State()
}

func (m caTestMirror) Apply(_ context.Context, candidate checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, signature cosign.Signature,
) (cosign.Signature, error) {
	return m.replica.Apply(candidate, records, proof, signature)
}

func (m caTestMirror) LatestSignature(context.Context) (
	checkpoint.State, cosign.Signature, bool, error,
) {
	return m.replica.LatestSignature()
}

func (m caTestMirror) SignSubtree(_ context.Context, state checkpoint.State,
	signature cosign.Signature, start, end uint64, hash merkle.Hash,
	proof []merkle.Hash,
) (cosign.Signature, error) {
	return m.replica.SignSubtree(state, signature, start, end, hash, proof)
}

func mtcCAOptions(t *testing.T, dir string) mtcOptions {
	t.Helper()
	caID, mirrorID := []byte{1}, []byte{2}
	origin, err := certificate.LogOrigin(caID, 1)
	if err != nil {
		t.Fatal(err)
	}
	caName, err := certificate.Name(caID)
	if err != nil {
		t.Fatal(err)
	}
	mirrorName, err := certificate.Name(mirrorID)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner(mirrorName, mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guardStore.Close() })
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caKey.Public().(*mldsa.PublicKey), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replica.Close() })
	return mtcOptions{
		Runtime: runtime.Options{
			JournalPath: filepath.Join(dir, "journal.db"),
			ViewPath:    filepath.Join(dir, "view.db"),
			Trust: certificate.Trust{
				Mode: certificate.TrustDirectKey,
				CAID: caID, MirrorID: mirrorID, LogNumber: 1,
				CAPublic:     caKey.Public().(*mldsa.PublicKey),
				MirrorPublic: mirrorKey.Public().(*mldsa.PublicKey),
				Revocation:   certificate.RevocationByPolicyNotRequired,
				Limits:       certificate.DefaultLimits(),
			},
			Signer: caKey, Guard: caTestGuard{guardStore},
			Mirror: caTestMirror{replica}, MaxEntries: 8, MaxBatch: 2,
			LandmarkCadence: time.Second, MaxLifetime: time.Hour,
		},
		ProvisionerID: "acme/mtc-test", MaxOutstanding: 2,
		CompletionPageSize: 2, LandmarkRetry: time.Second,
		WorkerInterval: time.Second, LandmarkInterval: time.Second,
		CompletionInterval: time.Second, MaxRetries: 1,
	}
}

func mtcCATestConfig(t *testing.T, dir string) *config.Config {
	t.Helper()
	cfg, err := config.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := filepath.Abs("testdata/secrets")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Root = []string{filepath.Join(secrets, "root_ca.crt")}
	cfg.IntermediateCert = filepath.Join(secrets, "intermediate_ca.crt")
	cfg.IntermediateKey = filepath.Join(secrets, "intermediate_ca_key")
	cfg.FederatedRoots = []string{filepath.Join(secrets, "federated_ca.crt")}
	cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "authority.db")}
	cfg.AuthorityConfig.AuthorityID = uuid.NewString()
	cfg.AuthorityConfig.Provisioners = provisioner.List{
		&provisioner.ACME{Name: "mtc-test", Type: "ACME"},
	}
	return cfg
}

func TestCAAttachesMTCBeforeServing(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, nil,
		func(t *testing.T, ca *CA, err error, cfg *config.Config,
			options mtcOptions, _ []net.Listener,
		) {
			if err != nil {
				t.Fatal(err)
			}
			issuer, found := acme.MTCOrderIssuerFromContext(ca.srv.BaseContext(nil))
			if !found || issuer.ProvisionerID() != options.ProvisionerID || ca.mtc == nil {
				t.Fatal("CA did not bind the configured MTC provisioner")
			}
			if err := issuer.BindMTCOrder(context.Background(), "order", "account",
				[32]byte{}, [32]byte{}); !errors.Is(err, errMTCUnavailable) {
				t.Fatalf("MTC issuance became active before service startup: %v", err)
			}
			originalAuthority := ca.auth
			if err := ca.Reload(); err == nil ||
				!strings.Contains(err.Error(), "MTC authority reload requires a full CA restart") ||
				ca.auth != originalAuthority {
				t.Fatalf("MTC reload changed the active authority: %v", err)
			}
			if err := ca.Stop(); err != nil {
				t.Fatal(err)
			}
			if ca.mtc.gate.active.Load() {
				t.Fatal("MTC issuance remained active after CA shutdown")
			}
			reopened, err := New(cfg, WithTLSConfig(ca.opts.tlsConfig))
			if err != nil {
				t.Fatalf("CA shutdown retained MTC store locks: %v", err)
			}
			if err := reopened.Stop(); err != nil {
				t.Fatal(err)
			}
		})
}

func TestCARefusesMTCWithoutConfiguredProvisioner(t *testing.T) {
	dir := t.TempDir()
	cfg := mtcCATestConfig(t, dir)
	options := mtcCAOptions(t, dir)
	options.ProvisionerID = "acme/missing"
	if _, err := New(cfg, withMTC(options)); !errors.Is(err, errMTCServices) {
		t.Fatalf("unknown MTC provisioner accepted: %v", err)
	}
	if _, err := os.Stat(options.Runtime.JournalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected MTC provisioner created journal: %v", err)
	}
}

func TestCARefusesMTCEnabledCRLWithoutIssuerCertificate(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil,
		func(cfg *config.Config) {
			cfg.CRL = &config.CRLConfig{Enabled: true}
			cfg.MTC.CACertificatePath = ""
		},
		func(t *testing.T, ca *CA, err error, _ *config.Config,
			options mtcOptions, _ []net.Listener,
		) {
			if err == nil {
				_ = ca.Stop()
				t.Fatal("MTC CRL started without an issuer certificate")
			}
			if !errors.Is(err, errMTCServices) {
				t.Fatalf("MTC CRL refusal came from another boundary: %v", err)
			}
			if _, statErr := os.Stat(options.Runtime.JournalPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("rejected MTC CRL created journal: %v", statErr)
			}
		})
}

func TestCAMTCSupervisorStopsBeforeClosingStores(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, nil,
		func(t *testing.T, ca *CA, err error, _ *config.Config,
			_ mtcOptions, _ []net.Listener,
		) {
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() { result <- ca.mtc.run(context.Background()) }()
			deadline := time.After(5 * time.Second)
			for {
				ca.mtc.mu.Lock()
				started := ca.mtc.done != nil
				ca.mtc.mu.Unlock()
				if started {
					break
				}
				select {
				case err := <-result:
					t.Fatalf("MTC services stopped before CA shutdown: %v", err)
				case <-deadline:
					t.Fatal("MTC services did not start")
				case <-time.After(time.Millisecond):
				}
			}
			if err := ca.Stop(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("MTC service did not stop cleanly: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("MTC service remained active after CA shutdown")
			}
		})
}

func TestCAMTCSupervisorReportsGuardFailure(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, nil,
		func(t *testing.T, ca *CA, err error, _ *config.Config,
			options mtcOptions, _ []net.Listener,
		) {
			if err != nil {
				t.Fatal(err)
			}
			if err := options.Runtime.Guard.(caTestGuard).store.Close(); err != nil {
				t.Fatal(err)
			}
			ca.mtc.options.MaxRetries = 0
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := ca.mtc.run(ctx); err == nil || ctx.Err() != nil {
				t.Fatalf("failed guard was not reported by supervisor: %v", err)
			}
			if ca.mtc.gate.active.Load() {
				t.Fatal("MTC issuance remained active after guard failure")
			}
			if err := ca.Stop(); err != nil {
				t.Fatal(err)
			}
		})
}

func TestCARunStopsWhenMTCGuardFails(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, nil,
		func(t *testing.T, ca *CA, err error, _ *config.Config,
			options mtcOptions, listeners []net.Listener,
		) {
			if err != nil {
				t.Fatal(err)
			}
			for _, listener := range listeners {
				if err := listener.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := options.Runtime.Guard.(caTestGuard).store.Close(); err != nil {
				t.Fatal(err)
			}
			ca.mtc.options.MaxRetries = 0
			result := make(chan error, 1)
			go func() { result <- ca.Run() }()
			select {
			case err := <-result:
				if err == nil || !strings.Contains(err.Error(), "MTC") {
					t.Fatalf("CA did not report failed MTC guard: %v", err)
				}
				if ca.mtc.gate.active.Load() {
					t.Fatal("CA kept MTC issuance active after service failure")
				}
			case <-time.After(10 * time.Second):
				_ = ca.Stop()
				t.Fatal("CA remained active after MTC guard failure")
			}
		})
}
