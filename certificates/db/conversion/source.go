// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
)

// SourceLimits are explicit admission bounds per store, including the
// independent witness. MaxBytes bounds the physical copy and, separately,
// the sum of logical keys and values. MaxRows includes table markers.
type SourceLimits struct {
	MaxFiles int
	MaxRows  int
	MaxBytes int
}

// Source describes a frozen local 0.4.0 database. Path is a bbolt file or
// a single Badger directory containing both its tables and its value logs.
// Freeze identifies the operator's independent evidence that all writers
// have stopped. Seal must be pinned before inspection. WorkDir is private,
// outside the source, under exclusively controlled ancestors. IssuerPEM is
// the original public certificate bundle. RA also requires a sealed witness.
type Source struct {
	Path        string
	Engine      registry.Engine
	Format      string
	Freeze      registry.Digest
	Seal        registry.Digest
	Limits      SourceLimits
	WorkDir     string
	WitnessPath string
	WitnessSeal registry.Digest
	IssuerPEM   []byte
	Admin       *AdminEvidence
}

type sourceRows = map[string]map[string][]byte

// Raw tables can include sensitive records. They stay inside the offline
// conversion process. Only fixed diagnostics and digests may be reported.
type sourceSnapshot struct {
	Rows          sourceRows
	Limits        SourceLimits
	Retired       map[registry.Digest]registry.Digest
	Inventory     registry.Digest
	AdminDigest   registry.Digest
	AdminApproval registry.Digest
	Authority     uuid.UUID
	IssuerHash    registry.Digest
	Certificates  map[string][]byte
	Metadata      map[string]db.CertificateData
	Revocations   map[string]db.RevokedCertificateInfo
	CRL           *db.CertificateRevocationListInfo
	Unknown       []string
	Orders        orderInventory
	RA            []ra.Receipt
}

var errSource = errors.New("conversion: frozen source cannot be verified")

func (l SourceLimits) valid() bool {
	return l.MaxFiles > 0 && l.MaxRows > 0 && l.MaxBytes > 0
}

func sourceField(h hash.Hash, v []byte) {
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(v))))
	h.Write(v)
}

func sourceInventory(src Source, rows sourceRows) registry.Digest {
	h := sha256.New()
	for _, v := range [][]byte{[]byte("bigfoot-conversion-inventory/v1"), []byte(src.Format), []byte(src.Engine), src.Seal[:], src.WitnessSeal[:]} {
		sourceField(h, v)
	}
	issuer := sha256.Sum256(src.IssuerPEM)
	sourceField(h, issuer[:])
	for _, table := range slices.Sorted(maps.Keys(rows)) {
		sourceField(h, []byte(table))
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(rows[table]))))
		for _, k := range slices.Sorted(maps.Keys(rows[table])) {
			sourceField(h, []byte(k))
			sourceField(h, rows[table][k])
		}
	}
	return registry.Digest(h.Sum(nil))
}

func (snap *sourceSnapshot) unknown(reason string) {
	if !slices.Contains(snap.Unknown, reason) {
		snap.Unknown = append(snap.Unknown, reason)
	}
}

// Drivers are never opened against the sealed files. In particular Badger
// may create a value log or remove orphaned tables even on a read-only open.
func readSource(src Source) (snap *sourceSnapshot, err error) {
	if src.Format != "0.4.0" || !src.Limits.valid() || src.Freeze == (registry.Digest{}) ||
		src.Seal == (registry.Digest{}) || (src.WitnessPath == "") != (src.WitnessSeal == (registry.Digest{})) {
		return nil, errSource
	}
	if _, err := maintenancecli.PrivateDirectory(src.WorkDir); err != nil || !sourceOutside(src.Path, src.WorkDir) {
		return nil, errSource
	}
	work, err := os.MkdirTemp(src.WorkDir, ".conversion-")
	if err != nil {
		return nil, errSource
	}
	defer func() {
		if os.RemoveAll(work) != nil {
			snap = nil
			err = errSource
		}
	}()
	clone := filepath.Join(work, "store")
	seal, err := copySealed(src.Path, src.Engine, src.Limits, clone)
	if err != nil || seal != src.Seal {
		return nil, errSource
	}
	rows, err := sourceReadRows(clone, src.Engine, src.Limits)
	if err != nil {
		return nil, errSource
	}
	snap = &sourceSnapshot{Rows: rows, Limits: src.Limits, Inventory: sourceInventory(src, rows)}
	if !snap.checkLegacy(src) {
		return snap, errSource
	}
	if !snap.checkAdministration(src) {
		snap.unknown("protected administrative inventory")
	}
	if !snap.checkSecurity(src.Engine) {
		snap.unknown("security register or replay state")
	}
	if src.WitnessPath != "" {
		witness := filepath.Join(work, "witness")
		seal, err := copySealed(src.WitnessPath, registry.Bolt, src.Limits, witness)
		if err != nil || seal != src.WitnessSeal {
			return nil, errSource
		}
		evidence, err := sourceReadRows(witness, registry.Bolt, src.Limits)
		if err != nil || !snap.checkRA(evidence) {
			snap.unknown("RA witness or journal")
		}
	}
	// The order reader uses the original NoSQL implementation, on the
	// disposable copy only. The source inventory was captured before open.
	driver, err := nosql.New(string(src.Engine), clone, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	if err != nil {
		return nil, errSource
	}
	if !snap.checkCAResults(driver) {
		snap.unknown("historical signing evidence")
	}
	snap.Orders, err = readOrders(context.Background(), driver, rows)
	if err != nil {
		snap.unknown("ACME order reconciliation")
	}
	if driver.Close() != nil {
		return nil, errSource
	}
	if !src.unchanged() {
		return nil, errSource
	}
	if len(snap.Unknown) != 0 {
		return snap, errSource
	}
	return snap, nil
}

func (src Source) unchanged() bool {
	seal, err := SourceSeal(src.Path, src.Engine, src.Limits)
	if err != nil || !bytes.Equal(seal[:], src.Seal[:]) {
		return false
	}
	if src.WitnessPath == "" {
		return true
	}
	seal, err = SourceSeal(src.WitnessPath, registry.Bolt, src.Limits)
	return err == nil && seal == src.WitnessSeal
}
