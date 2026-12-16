// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type localGuard struct{ store *guard.Store }

func (g localGuard) Reserve(_ context.Context, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
) (guard.Reservation, error) {
	return g.store.Reserve(id, candidate, proof)
}

func (g localGuard) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return g.store.Lookup(id)
}

func (g localGuard) Latest(context.Context) (guard.Reservation, bool, error) {
	return g.store.Latest()
}

func (g localGuard) Confirm(_ context.Context, id [32]byte) error {
	return g.store.Confirm(id)
}

type localMirror struct{ replica *mirror.Replica }

func (m localMirror) State(context.Context) (checkpoint.State, error) {
	return m.replica.State()
}

func (m localMirror) Apply(_ context.Context, candidate checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, signature cosign.Signature,
) (cosign.Signature, error) {
	return m.replica.Apply(candidate, records, proof, signature)
}

func (m localMirror) LatestSignature(context.Context) (
	checkpoint.State, cosign.Signature, bool, error,
) {
	return m.replica.LatestSignature()
}

func (m localMirror) SignSubtree(_ context.Context, state checkpoint.State,
	signature cosign.Signature, start, end uint64, hash merkle.Hash,
	proof []merkle.Hash,
) (cosign.Signature, error) {
	return m.replica.SignSubtree(state, signature, start, end, hash, proof)
}

func testRuntimeOptions(t *testing.T, dir string, mirrorOrigin string) Options {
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
	if mirrorOrigin == "" {
		mirrorOrigin = origin
	}
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), mirrorOrigin, caName,
		caKey.Public().(*mldsa.PublicKey), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replica.Close() })
	return Options{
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
		Signer: caKey, Guard: localGuard{guardStore},
		Mirror: localMirror{replica}, MaxEntries: 8, MaxBatch: 2,
		LandmarkCadence: time.Second, MaxLifetime: time.Hour,
	}
}

func TestOpenReconcilesRealStores(t *testing.T) {
	dir := t.TempDir()
	options := testRuntimeOptions(t, dir, "")
	opened, err := Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Issuer.Origin() == "" || opened.Worker == nil ||
		opened.Landmark == nil {
		t.Fatal("runtime did not construct the MTC components")
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(options.JournalPath); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRefusesInvalidStoresAndSigner(t *testing.T) {
	t.Run("typed nil clients", func(t *testing.T) {
		for _, missing := range []string{"signer", "guard", "mirror"} {
			t.Run(missing, func(t *testing.T) {
				options := testRuntimeOptions(t, t.TempDir(), "")
				switch missing {
				case "signer":
					var signer *mldsa.PrivateKey
					options.Signer = signer
				case "guard":
					var guardClient *localGuard
					options.Guard = guardClient
				case "mirror":
					var mirrorClient *localMirror
					options.Mirror = mirrorClient
				}
				if _, err := Open(context.Background(), options); !errors.Is(err, ErrConfiguration) {
					t.Fatalf("typed nil %s accepted: %v", missing, err)
				}
				if _, err := os.Stat(options.JournalPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("invalid configuration created journal: %v", err)
				}
			})
		}
	})
	t.Run("same file", func(t *testing.T) {
		dir := t.TempDir()
		options := testRuntimeOptions(t, dir, "")
		options.ViewPath = options.JournalPath
		if _, err := Open(context.Background(), options); !errors.Is(err, ErrConfiguration) {
			t.Fatalf("same journal and view accepted: %v", err)
		}
		if _, err := os.Stat(options.JournalPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid configuration created journal: %v", err)
		}
	})
	t.Run("different signer", func(t *testing.T) {
		dir := t.TempDir()
		options := testRuntimeOptions(t, dir, "")
		other, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		options.Signer = crypto.Signer(other)
		if _, err := Open(context.Background(), options); !errors.Is(err, ErrConfiguration) {
			t.Fatalf("discordant CA signer accepted: %v", err)
		}
	})
	t.Run("hardlinked files", func(t *testing.T) {
		dir := t.TempDir()
		options := testRuntimeOptions(t, dir, "")
		if err := os.WriteFile(options.JournalPath, []byte("existing"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(options.JournalPath, options.ViewPath); err != nil {
			t.Skipf("filesystem does not support test hardlinks: %v", err)
		}
		if _, err := Open(context.Background(), options); !errors.Is(err, ErrConfiguration) {
			t.Fatalf("hardlinked journal and view accepted: %v", err)
		}
	})
	t.Run("divergent mirror", func(t *testing.T) {
		dir := t.TempDir()
		otherOrigin, err := certificate.LogOrigin([]byte{3}, 1)
		if err != nil {
			t.Fatal(err)
		}
		options := testRuntimeOptions(t, dir, otherOrigin)
		if _, err := Open(context.Background(), options); !errors.Is(err, worker.ErrDivergent) {
			t.Fatalf("divergent mirror accepted: %v", err)
		}
		origin, err := certificate.LogOrigin(options.Trust.CAID,
			options.Trust.LogNumber)
		if err != nil {
			t.Fatal(err)
		}
		journal, err := ledger.Open(options.JournalPath, origin, options.MaxEntries)
		if err != nil {
			t.Fatalf("failed startup retained the journal lock: %v", err)
		}
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
