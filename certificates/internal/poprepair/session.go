// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package poprepair

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	acmenosql "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
)

// Session owns one diagnosis-confirmation interval. The caller retains the
// already opened database handles exclusively until it closes the session;
// a separate CA process must not run. A fresh session uses a fresh backup.
type Session struct {
	ACME      *acmenosql.DB
	Authority *authoritydb.DB
	Backup    *Pair
	identity  [sha256.Size]byte
}

// Start verifies both physical backups before constructing the ACME adapter.
// The stored capacity must already be in the v2 format, so ConfigurePoP does
// not migrate it before the operator confirms a repair.
func Start(acmeStore, authorityStore nosql.DB,
	authority *authoritydb.DB, driver, acmePath, authorityPath,
	backupPath string, capacity, perAccount, orderBytes int,
) (*Session, error) {
	if acmeStore == nil || authorityStore == nil || authority == nil ||
		authority.DB != authorityStore ||
		capacity <= 0 || perAccount <= 0 || orderBytes <= 0 {
		return nil, errors.New("invalid offline PoP stores or capacity")
	}
	metadata, err := acmeStore.Get([]byte("acme_pop_metadata"),
		[]byte("slotCapacity"))
	if err != nil || string(metadata) != fmt.Sprintf("v2:%d", capacity) {
		return nil, errors.New("offline PoP capacity metadata is absent or changed")
	}
	backup, err := CopyOpenedPair(acmeStore, authorityStore, driver,
		acmePath, authorityPath, backupPath)
	if err != nil {
		return nil, err
	}
	acmeDB, err := acmenosql.New(acmeStore)
	if err != nil {
		return nil, err
	}
	if err := acmeDB.ConfigurePoP(capacity, perAccount, orderBytes); err != nil {
		return nil, err
	}
	material := struct {
		ACME      *Backup
		Authority *Backup
	}{ACME: backup.ACME, Authority: backup.Authority}
	encoded, err := json.Marshal(material)
	if err != nil {
		return nil, err
	}
	return &Session{
		ACME: acmeDB, Authority: authority, Backup: backup,
		identity: sha256.Sum256(encoded),
	}, nil
}

// Diagnosis includes a one-session confirmation digest. No certificate,
// private key, MAC, verifier or full account record is returned.
type Diagnosis struct {
	State        acmenosql.OfflinePoPDiagnosis
	Confirmation string
}

func (s *Session) Diagnose(ctx context.Context, orderID string,
	now time.Time,
) (*Diagnosis, error) {
	if s == nil || s.ACME == nil || s.Authority == nil {
		return nil, errors.New("offline PoP session is unavailable")
	}
	state, err := s.ACME.DiagnoseOfflinePoP(ctx, s.Authority, orderID, now)
	if err != nil {
		return nil, err
	}
	confirmation, err := s.confirmation(state)
	if err != nil {
		return nil, err
	}
	return &Diagnosis{State: *state,
		Confirmation: hex.EncodeToString(confirmation[:])}, nil
}

// Apply re-reads the same order and both stores before any mutation. It
// rejects an old digest, a changed action and a diagnostic-only incident.
func (s *Session) Apply(ctx context.Context, orderID,
	confirmation string, now time.Time,
	confirmStored func(context.Context, string, []*x509.Certificate) error,
) error {
	if s == nil || s.ACME == nil || s.Authority == nil ||
		len(confirmation) != 2*sha256.Size {
		return errors.New("invalid offline PoP confirmation")
	}
	diagnosis, err := s.Diagnose(ctx, orderID, now)
	if err != nil {
		return err
	}
	if diagnosis.Confirmation != confirmation ||
		diagnosis.State.Action == "conserve" {
		return errors.New("offline PoP state changed or cannot be repaired")
	}
	return s.ACME.RepairOfflinePoP(ctx, s.Authority, orderID,
		diagnosis.State.StateHash, diagnosis.State.Action, now,
		confirmStored)
}

func (s *Session) confirmation(state *acmenosql.OfflinePoPDiagnosis) (
	[sha256.Size]byte, error,
) {
	encoded, err := json.Marshal(struct {
		Session [sha256.Size]byte
		OrderID string
		Action string
		State [sha256.Size]byte
	}{s.identity, state.OrderID, state.Action, state.StateHash})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}
