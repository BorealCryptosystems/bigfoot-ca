// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/smallstep/nosql/database"
)

// BuildConfiguredMTCGenerationContinuity reads an existing authority journal
// through nosql and produces public evidence for one exact candidate. The
// operator must stop its writers and control the configuration/store paths.
// No key is loaded, no PKI effect is replayed, and no trust state is installed.
// Store opens follow the native recovery rules of the configured driver.
// An empty replacement needs neither a configuration nor an open journal.
func BuildConfiguredMTCGenerationContinuity(ctx context.Context, cfg *config.Config,
	destination truststate.GenerationHeadsV1, payload, referenceBytes []byte,
	now time.Time, maxBytes int,
) (result []byte, resultErr error) {
	if ctx == nil {
		return nil, truststate.ErrState
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	document, err := truststate.DecodeTrustGenerationV1(payload, now, maxBytes)
	if err != nil {
		return nil, err
	}
	identity, err := document.Instance.Identity()
	if err != nil || destination.Instance != identity || destination.PolicyVersion >= document.PolicyVersion {
		return nil, truststate.ErrRollback
	}
	if _, err := truststate.EncodeGenerationHeads(destination, database.MaxBoundedGetValueBytes); err != nil {
		return nil, err
	}
	references, err := truststate.DecodeGenerationReferences(referenceBytes, payload, now, maxBytes)
	if err != nil {
		return nil, err
	}
	retained := document.Resolution != nil
	for _, log := range document.Logs {
		retained = retained || len(log.Retained) != 0
	}
	if !retained {
		return truststate.BuildGenerationContinuity(ctx, destination, payload, references, nil, now, maxBytes)
	}
	if cfg == nil || cfg.MTC == nil || cfg.DB == nil || cfg.AuthorityConfig == nil {
		return nil, errors.New("continuity requires the existing MTC authority configuration")
	}
	pin := document.Instance
	if pin.AuthorityID != cfg.AuthorityConfig.AuthorityID || !bytes.Equal(pin.CAID, cfg.MTC.CAID) ||
		!bytes.Equal(pin.CAPublic, cfg.MTC.CAPublic) {
		return nil, errors.New("continuity candidate differs from the configured CA instance")
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || role.Role != string(mtcAuthorityRole) {
		return nil, errors.New("continuity requires an existing MTC authority role")
	}
	owner, err := openRoleStore(cfg.DB, false)
	if err != nil {
		// A driver diagnostic can include connection credentials.
		return nil, errors.Join(errors.New("continuity source store is unavailable"), ctx.Err())
	}
	defer func() {
		if err := owner.Shutdown(); err != nil {
			resultErr = errors.Join(resultErr, errors.New("continuity source store could not close"))
		}
	}()
	if err := ensureAuthorityRole(owner, cfg, &options{}); err != nil {
		return nil, errors.Join(errors.New("continuity source role or layout does not match the configuration"), ctx.Err())
	}
	var family *ledger.NoSQLFamily
	if cfg.MTC.LastLogNumber != 0 {
		family, err = openConfiguredMTCFamily(ctx, owner, cfg.MTC)
		if err != nil {
			return nil, err
		}
	}
	sources := make(map[uint16]truststate.GenerationTreeSource)
	limit := document.Limits.MaxCertificateBytes
	logs := document.Logs
	if r := document.Resolution; r != nil {
		logs = append([]truststate.GenerationLog{{Number: r.Resume.Log}}, logs...)
	}
	for i, log := range logs {
		if len(log.Retained) == 0 && (i != 0 || document.Resolution == nil) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var journal *ledger.NoSQLJournal
		if family != nil {
			journal, err = family.Journal(ctx, log.Number, limit, limit)
		} else if log.Number == cfg.MTC.LogNumber {
			var origin string
			origin, err = certificate.LogOrigin(cfg.MTC.CAID, log.Number)
			if err == nil {
				journal, err = ledger.OpenLocalNoSQLJournal(owner, origin, cfg.MTC.MaxEntries, limit, limit)
			}
		} else {
			return nil, errors.New("continuity journal is outside the configured source")
		}
		if err != nil {
			return nil, err
		}
		sources[log.Number] = journal
	}
	return truststate.BuildGenerationContinuity(ctx, destination, payload, references, sources, now, maxBytes)
}
