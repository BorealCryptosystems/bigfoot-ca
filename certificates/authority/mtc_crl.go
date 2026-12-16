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
	previous, err := store.GetCRL()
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
	revoked, err := store.GetRevokedCertificates()
	if err != nil || revoked == nil {
		return errors.New("MTC revocation records unavailable")
	}
	_, maxEntries := engine.CRLBounds()
	if maxEntries <= 0 {
		return errors.New("MTC CRL entry bound is unavailable")
	}
	entries := make([]x509.RevocationListEntry, 0,
		min(len(*revoked), maxEntries))
	for _, record := range *revoked {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		serial, ok := new(big.Int).SetString(record.Serial, 10)
		if !ok || serial.Sign() <= 0 || serial.BitLen() > 64 {
			return errors.New("invalid revoked certificate serial")
		}
		belongs, err := engine.ContainsCompletedSerial(serial.Uint64())
		if err != nil {
			return err
		}
		if !belongs || !record.ExpiresAt.IsZero() &&
			record.ExpiresAt.Before(now.Add(-config.DefaultCRLExpiredDuration)) {
			continue
		}
		if len(entries) == maxEntries {
			return errors.New("MTC CRL entry bound exceeded")
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber: serial, RevocationTime: record.RevokedAt,
			ReasonCode: record.ReasonCode,
		})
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
	return store.StoreMTCCRL(&db.CertificateRevocationListInfo{
		Number: number, ExpiresAt: list.NextUpdate,
		Duration: duration, DER: der,
	}, engine.Origin())
}
