// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"math"
	"math/big"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
)

// GenerateMTCCRL publishes a complete direct CRL through the existing AuthDB
// CRL slot. The CA certificate is supplied from trusted configuration. The
// authority instance must own this MTC issuer's CRL slot exclusively.
func (a *Authority) GenerateMTCCRL(ctx context.Context, engine *issuer.Issuer,
	caDER []byte, now time.Time,
) error {
	if a == nil || !a.mtcRole || a.config == nil || engine == nil || ctx == nil || ctx.Err() != nil ||
		!a.config.CRL.IsEnabled() || len(caDER) == 0 || now.IsZero() {
		return errors.New("MTC CRL generation is not configured")
	}
	store, ok := a.db.(*db.DB)
	if !ok {
		return db.ErrNotImplemented
	}
	a.crlMutex.Lock()
	defer a.crlMutex.Unlock()
	origin, err := engine.CRLOrigin(ctx)
	if err != nil || origin == "" {
		return errors.Join(errors.New("MTC CRL population is unavailable"), err)
	}
	if store.SQLSchemaValidationOnly() {
		var err error
		now, err = store.ServerNow(ctx)
		if err != nil || now.IsZero() {
			return errors.New("MTC SQL CRL server clock is unavailable")
		}
	}
	previous, err := store.ReadMTCCRLForGeneration()
	if err != nil && !database.IsErrNotFound(err) {
		return err
	}
	if previous != nil && previous.Number == math.MaxInt64 {
		return errors.New("MTC CRL number exhausted")
	}
	if previous != nil {
		priorList, priorErr := x509.ParseRevocationList(previous.DER)
		ca, caErr := x509.ParseCertificate(caDER)
		if priorErr != nil || caErr != nil ||
			!bytes.Equal(priorList.RawIssuer, ca.RawSubject) ||
			len(priorList.AuthorityKeyId) != 0 &&
				!bytes.Equal(priorList.AuthorityKeyId, ca.SubjectKeyId) {
			return errors.New("existing CRL belongs to another issuer")
		}
	}
	number := int64(0)
	if previous != nil {
		number = previous.Number + 1
	}
	duration := config.DefaultCRLCacheDuration.Duration
	if a.config.CRL.CacheDuration != nil {
		duration = a.config.CRL.CacheDuration.Duration
	}
	if duration <= 0 || now.Add(duration).Before(now) {
		return errors.New("MTC CRL duration is invalid")
	}
	_, maxEntries := engine.CRLBounds()
	if maxEntries <= 0 {
		return errors.New("MTC CRL entry bound is unavailable")
	}
	revocationSnapshot, sqlFenced, err :=
		store.MTCCRLRevocationSnapshot(ctx)
	if err != nil {
		return err
	}
	entries := make([]x509.RevocationListEntry, 0, min(maxEntries, 1024))
	if err := store.ForEachMTCRevocation(ctx, func(record db.RevokedCertificateInfo) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		serial, ok := new(big.Int).SetString(record.Serial, 10)
		if !ok || serial.Sign() <= 0 || serial.BitLen() > 64 {
			return errors.New("invalid revoked certificate serial")
		}
		belongs, err := engine.ContainsCRLSerial(ctx, serial.Uint64())
		if err != nil {
			return err
		}
		if !belongs || !record.ExpiresAt.IsZero() &&
			record.ExpiresAt.Before(now.Add(-config.DefaultCRLExpiredDuration)) {
			return nil
		}
		if len(entries) == maxEntries {
			return errors.New("MTC CRL entry bound exceeded")
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber: serial, RevocationTime: record.RevokedAt,
			ReasonCode: record.ReasonCode,
		})
		return nil
	}); err != nil {
		return err
	}
	list := &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: now,
		NextUpdate: now.Add(duration), RevokedCertificateEntries: entries,
	}
	der, err := engine.CreateDirectCRL(caDER, list)
	if err != nil || ctx.Err() != nil {
		if err != nil {
			return err
		}
		return ctx.Err()
	}
	parsed, err := x509.ParseRevocationList(der)
	if err != nil || parsed.Number == nil || !parsed.Number.IsInt64() ||
		parsed.Number.Int64() != number ||
		!parsed.NextUpdate.After(parsed.ThisUpdate) {
		return errors.New("MTC CRL DER differs from requested metadata")
	}
	info := &db.CertificateRevocationListInfo{
		Number: number, ExpiresAt: parsed.NextUpdate,
		Duration: duration, DER: der,
	}
	if sqlFenced {
		return store.StoreMTCCRLWithSnapshot(ctx, info, origin,
			revocationSnapshot)
	}
	return store.StoreMTCCRL(info, origin)
}
