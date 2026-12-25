// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// Reconstruct exactly the prefix present in the last signed list. Pending
// decisions follow it in deterministic order. No inference of publication
// or of successful delivery is made from absence in that list.
func (j *importJob) importStatus(ctx context.Context, s *registry.Store) error {
	revocations := maps.Clone(j.snap.Revocations)
	serials := make([]string, 0, len(revocations))
	if last := j.snap.CRL; last != nil {
		list, err := x509.ParseRevocationList(last.DER)
		if err != nil || list.Number == nil || !list.Number.IsInt64() || list.Number.Int64() != last.Number ||
			j.plan.Issuers[0].Bound == "" {
			return ErrUnresolved
		}
		for _, entry := range list.RevokedCertificateEntries {
			if entry.SerialNumber == nil {
				return ErrUnresolved
			}
			serial := entry.SerialNumber.String()
			_, ok := revocations[serial]
			if !ok || j.bySerial[serial].Path.Generation != j.plan.Issuers[0].Generation {
				return ErrUnresolved
			}
			serials = append(serials, serial)
			delete(revocations, serial)
		}
	}
	serials = append(serials, slices.Sorted(maps.Keys(revocations))...)
	for _, serial := range serials {
		if err := ctx.Err(); err != nil {
			return err
		}
		rev := j.snap.Revocations[serial]
		b, ok := j.bySerial[serial]
		if !ok || rev.Serial != serial || rev.RevokedAt.IsZero() ||
			rev.ProvisionerID != "" && rev.ProvisionerID != j.snap.Metadata[serial].Provisioner.ID {
			return ErrUnresolved
		}
		// The old record can include a token identifier or free-form text.
		// Keep its digest, not the sensitive payload, in the operational index.
		r := registry.RevocationRequest{
			Authority: j.config.Site.Authority, Epoch: j.config.Epoch, Revision: j.config.Revision,
			Issuance: b.ID, Reason: rev.ReasonCode, At: rev.RevokedAt.UTC().Truncate(time.Second),
			Actor: j.plan.Approval, Proof: sha256.Sum256(j.snap.Rows["revoked_x509_certs"][serial]),
		}
		if err := s.ImportRevocation(r); err != nil {
			return err
		}
	}
	for n, i := range j.plan.Issuers {
		if i.Bound == "" {
			continue
		}
		var der []byte
		if n == 0 && j.snap.CRL != nil {
			der = j.snap.CRL.DER
		}
		if err := s.ImportList(j.paths[j.owners[i.Generation]], i.Bound, der); err != nil {
			return err
		}
	}
	return nil
}

func (j *importJob) checkContents(ctx context.Context, s *registry.Store) (Inventory, error) {
	var count Inventory
	raw, err := s.ImportedEvidence(registry.InventoryArchive, j.config.Site.Source)
	if err != nil {
		return count, err
	}
	var saved conversionSummary
	want, err := json.Marshal(j.summary())
	if err != nil || !bytes.Equal(raw, want) || json.Unmarshal(raw, &saved) != nil {
		return count, ErrUnresolved
	}
	// These digests identify the approved source. They are read back
	// from the archive, not hashes of the differently encoded target.
	count.AdminDigest = saved.Inventory.AdminDigest
	count.AdminApproval = saved.Inventory.AdminApproval
	count.Digest = saved.Inventory.Digest
	issued := make(map[uuid.UUID]uint64)
	revoked := make(map[uuid.UUID]uint64)
	restricted := make(map[uuid.UUID]bool)
	for _, b := range j.plan.Leaves {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		v, err := s.Resolve(b.Serial, b.Path.Generation)
		if err != nil || !v.Historical || v.ID != b.ID || v.Request.Path != b.Path ||
			v.Request.Publication != j.paths[b.Path] || v.Request.Proof != b.Evidence {
			return count, ErrUnresolved
		}
		result, err := s.Receipt(v.ID)
		if err != nil || result.Fingerprint != b.Fingerprint ||
			!bytes.Equal(result.Leaf, j.snap.Certificates[b.Serial]) {
			return count, ErrUnresolved
		}
		count.Leaves++
		issued[b.Path.Generation]++
		r, err := s.Revocation(v.ID)
		old, ok := j.snap.Revocations[b.Serial]
		if !ok {
			if err != registry.ErrMissing {
				return count, ErrUnresolved
			}
			continue
		}
		if err != nil || r.Fingerprint != b.Fingerprint || r.Serial != b.Serial || r.Request.Reason != old.ReasonCode ||
			!r.Request.At.Equal(old.RevokedAt.UTC().Truncate(time.Second)) {
			return count, ErrUnresolved
		}
		count.Revocations++
		revoked[b.Path.Generation]++
	}
	for _, i := range j.plan.Issuers {
		p, err := i.Reference()
		if err != nil {
			return count, err
		}
		chain, err := s.LoadPath(p)
		if err != nil || chain.KeyRef != i.KeyRef || !slices.EqualFunc(chain.DER, i.Chain, bytes.Equal) {
			return count, ErrUnresolved
		}
		cert, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
		if err != nil {
			return count, ErrUnresolved
		}
		if j.snap.Retired[sha256.Sum256(cert.RawSubjectPublicKeyInfo)] == p.Version {
			restricted[p.Generation] = true
		}
	}
	for n, i := range j.plan.Issuers {
		p := j.owners[i.Generation]
		if i.IDP == "" {
			continue
		}
		scope := j.paths[p]
		if err := s.CheckImportedCounts(i.Generation, scope, issued[i.Generation], revoked[i.Generation], restricted[i.Generation]); err != nil {
			return count, err
		}
		h, err := s.CRLStatus(scope)
		bound := i.Bound
		if bound == "0" {
			bound = ""
		}
		if err != nil || h.Reserved != bound || h.Policy.Owner != p {
			return count, ErrUnresolved
		}
		if n == 0 && j.snap.CRL != nil {
			der, err := s.ImportedList(scope)
			if err != nil || !bytes.Equal(der, j.snap.CRL.DER) {
				return count, ErrUnresolved
			}
			list, err := x509.ParseRevocationList(der)
			if err != nil || list.Number == nil || !list.Number.IsInt64() {
				return count, ErrUnresolved
			}
			count.HasList = true
			count.ListNumber = list.Number.Int64()
		}
	}
	for _, r := range j.report.Orders {
		if err := archive(s, registry.OrderArchive, r.Order, r, false); err != nil {
			return count, err
		}
		count.Orders++
	}
	if _, err := j.operations(s, false); err != nil {
		return count, err
	}
	totals, err := s.ImportedTotals()
	if err != nil {
		return count, err
	}
	if totals.Inventories != 1 || totals.Leaves != uint64(count.Leaves) || totals.Revocations != uint64(count.Revocations) ||
		totals.Orders != uint64(count.Orders) || totals.Operations != uint64(len(j.snap.RA)) {
		return count, ErrUnresolved
	}
	count.Operations = int(totals.Operations)
	count.Authority = s.AuthorityID()
	count.Issuer = j.owners[j.plan.Issuers[0].Generation].Version
	return count, nil
}

func (j *importJob) validate(ctx context.Context, src Source, dir string, cutover bool) (out error) {
	open := registry.Open
	if cutover {
		open = registry.OpenConversion
	}
	s, err := open(dir, j.config)
	if err != nil {
		return err
	}
	defer func() {
		if s.Close() != nil {
			out = registry.ErrUncertain
		}
	}()
	after, err := j.checkContents(ctx, s)
	if err != nil {
		return err
	}
	security, err := OpenLegacySecurity(ctx, dir, src.Engine, j.report.ACME, src.Limits)
	if err != nil {
		return err
	}
	after.Security = security.Counts()
	before := j.report.Before
	if before.HasList != after.HasList || before.Security != after.Security || before.AdminDigest != after.AdminDigest || before.AdminApproval != after.AdminApproval ||
		before.Digest != after.Digest || before.Issuer != after.Issuer || after.Authority != j.plan.Authority ||
		before.Leaves != after.Leaves || before.Revocations != after.Revocations || before.ListNumber != after.ListNumber ||
		before.Orders != after.Orders || before.Operations != after.Operations {
		return ErrUnresolved
	}
	if !src.unchanged() {
		return ErrUnresolved
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if cutover {
		if err = s.SealConversion(j.config.Site.Source); err != nil {
			return err
		}
	}
	j.report.After = after
	return nil
}
