// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql/database"
)

// MTCInventoryReport describes durable public records, not current client
// acceptance. A stored checkpoint need not have been promoted or freshly
// cosigned; a landmark listed here is not a reader's trusted subtree.
type MTCInventoryReport struct {
	Schema            int               `json:"schema"`
	Kind              string            `json:"kind"`
	AsOf              time.Time         `json:"asOf"`
	Authority         string            `json:"authority"`
	CAID              string            `json:"caId"`
	CAPublicSHA256    string            `json:"caPublicSHA256"`
	CurrentLog        uint16            `json:"currentLog"`
	LastConfiguredLog uint16            `json:"lastConfiguredLog"`
	Logs              []MTCInventoryLog `json:"logs"`
}

type MTCInventoryLog struct {
	Number               uint16            `json:"number"`
	MirrorID             string            `json:"mirrorId"`
	MirrorPublicSHA256   string            `json:"mirrorPublicSHA256"`
	State                checkpoint.State  `json:"state"`
	DurableCheckpoint    checkpoint.State  `json:"durableCheckpoint"`
	CheckpointNoteSHA256 string            `json:"checkpointNoteSHA256,omitempty"`
	PendingCheckpoint    bool              `json:"pendingCheckpoint"`
	Landmarks            []ledger.Landmark `json:"landmarks"`
}

// InspectMTCInventory is a local, stopped-writer operation through nosql.
// It opens existing stores read-only, checks the durable role, and loads no
// signer, client key or network endpoint. maxRows bounds logs plus landmarks;
// maxBytes bounds the JSON report, with at most one bounded extra log in memory.
// lockTimeout bounds native file-lock acquisition. Shared drivers retain their
// configured nosql connection/operation limits. No store is created or repaired.
func InspectMTCInventory(ctx context.Context, cfg *config.Config, now time.Time,
	maxRows int, maxBytes int64, lockTimeout time.Duration,
) (report MTCInventoryReport, resultErr error) {
	if ctx == nil || cfg == nil || cfg.MTC == nil || cfg.DB == nil || cfg.AuthorityConfig == nil ||
		now.IsZero() || maxRows <= 0 || maxBytes <= 0 || maxBytes > 64<<20 || lockTimeout <= 0 {
		return report, errors.New("MTC inventory requires an existing authority, report instant and bounded limits")
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || role.Role != string(mtcAuthorityRole) {
		return report, errors.New("MTC inventory requires a configured MTC role")
	}
	owner, err := db.OpenExistingForRole(cfg.DB, database.FileOptions{ReadOnly: true, ExistingOnly: true, LockTimeout: lockTimeout})
	if err != nil {
		return report, errors.Join(errors.New("MTC inventory store is unavailable"), ctx.Err())
	}
	defer func() {
		if err := owner.Shutdown(); err != nil {
			resultErr = errors.Join(resultErr, errors.New("MTC inventory store could not close"))
		}
	}()
	if err := ensureAuthorityRole(owner, cfg, &options{}); err != nil {
		return report, errors.Join(errors.New("MTC inventory durable role does not match the configuration"), ctx.Err())
	}
	first, current := cfg.MTC.LogNumber, cfg.MTC.LogNumber
	var family *ledger.NoSQLFamily
	if cfg.MTC.LastLogNumber != 0 {
		family, err = openConfiguredMTCFamily(ctx, owner, cfg.MTC)
		if err != nil {
			return report, err
		}
		_, current, err = family.Current(ctx)
		if err != nil {
			return report, err
		}
		first = 1
	}
	if int(current)-int(first)+1 > maxRows {
		return report, ledger.ErrLimit
	}
	caPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.CAPublic)
	if err != nil {
		return report, err
	}
	caHash := sha256.Sum256(cfg.MTC.CAPublic)
	report = MTCInventoryReport{
		Schema: 1, Kind: "mtc", AsOf: now.UTC(), Authority: cfg.AuthorityConfig.AuthorityID,
		CAID: hex.EncodeToString(cfg.MTC.CAID), CAPublicSHA256: hex.EncodeToString(caHash[:]),
		CurrentLog: current, LastConfiguredLog: max(cfg.MTC.LogNumber, cfg.MTC.LastLogNumber),
		Logs: make([]MTCInventoryLog, 0, int(current)-int(first)+1),
	}
	header, err := json.Marshal(report)
	if err != nil || int64(len(header)) > maxBytes {
		return MTCInventoryReport{}, ledger.ErrLimit
	}
	encodedBytes := int64(len(header))
	rows := 0
	for number := uint32(first); number <= uint32(current); number++ {
		if err := ctx.Err(); err != nil {
			return MTCInventoryReport{}, err
		}
		limit := certificate.DefaultLimits().MaxCertificateBytes
		var journal *ledger.NoSQLJournal
		if family != nil {
			journal, err = family.Journal(ctx, uint16(number), limit, limit)
		} else {
			journal, err = ledger.OpenLocalNoSQLJournal(owner, role.Origin, cfg.MTC.MaxEntries, limit, limit)
		}
		if err != nil {
			return MTCInventoryReport{}, err
		}
		item, err := inspectMTCInventoryLog(journal, uint16(number), cfg.MTC.MirrorID, cfg.MTC.MirrorPublic, now, maxRows-rows)
		if err != nil {
			return MTCInventoryReport{}, err
		}
		if family != nil && uint16(number) < current {
			closed, err := family.Closed(ctx, uint16(number), caPublic)
			if err != nil {
				return MTCInventoryReport{}, err
			}
			item.MirrorID = hex.EncodeToString(closed.MirrorID)
			item.MirrorPublicSHA256 = hex.EncodeToString(closed.MirrorFingerprint[:])
		}
		rows += 1 + len(item.Landmarks)
		if rows > maxRows {
			return MTCInventoryReport{}, ledger.ErrLimit
		}
		encoded, err := json.Marshal(item)
		if err != nil {
			return MTCInventoryReport{}, err
		}
		encodedBytes += int64(len(encoded))
		if len(report.Logs) != 0 {
			encodedBytes++
		}
		if encodedBytes > maxBytes {
			return MTCInventoryReport{}, ledger.ErrLimit
		}
		report.Logs = append(report.Logs, item)
	}
	return report, ctx.Err()
}

func inspectMTCInventoryLog(journal *ledger.NoSQLJournal, number uint16, mirrorID, mirrorPublic []byte,
	now time.Time, maxRows int,
) (item MTCInventoryLog, err error) {
	if maxRows <= 1 {
		return item, ledger.ErrLimit
	}
	item.Number, item.MirrorID = number, hex.EncodeToString(mirrorID)
	hash := sha256.Sum256(mirrorPublic)
	item.MirrorPublicSHA256 = hex.EncodeToString(hash[:])
	item.State, err = journal.State()
	if err != nil {
		return item, err
	}
	state, note, present, err := journal.PublishedCheckpoint()
	if err != nil {
		return item, err
	}
	item.DurableCheckpoint = state
	if present {
		hash := sha256.Sum256(note)
		item.CheckpointNoteSHA256 = hex.EncodeToString(hash[:])
	}
	_, item.PendingCheckpoint, err = journal.Pending()
	if err != nil {
		return item, err
	}
	_, item.Landmarks, err = journal.ActiveLandmarks(now, maxRows-1)
	return item, err
}
