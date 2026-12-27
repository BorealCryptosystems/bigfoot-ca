// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// Internal links are covered by the existing independent witness. A
// revocation references the original issuance and has its own proof.
type routeEvidence struct {
	Binding    authority.RABinding `json:"issuance"`
	Revocation *revocationIntent   `json:"revocation,omitempty"`
}

type revocationIntent struct {
	Leaf        registry.Digest
	Actor       registry.Digest
	Reason      int
	At, Expires time.Time
}

func (v revocationIntent) input(rec record) authority.RARevocation {
	return authority.RARevocation{Binding: rec.Routed.Binding, Actor: v.Actor, Proof: sha256.Sum256([]byte("ra-revocation/v1\x00" + rec.Receipt.Digest)), Leaf: v.Leaf, Reason: v.Reason, At: v.At}
}

func raPrincipal(r Receipt) registry.Digest {
	return sha256.Sum256([]byte("ra-principal/v1\x00" + r.Authority + "\x00" + r.Provisioner + "\x00" + r.Owner + "\x00" + r.Module))
}

func raIntent(r Receipt) registry.Digest {
	return sha256.Sum256([]byte("ra-intent/v1\x00" + r.Authority + "\x00" + r.ID))
}

// origin never resolves a target solely by the serial. Look up the
// witnessed attribution and require owner, module and exact old DER.
func (s *Service) origin(req Request, ownerID string) (record, error) {
	var empty record
	id, err := s.store.GetBounded(table, owner(req.Serial), 128)
	if database.IsErrNotFound(err) {
		return empty, errDenied
	}
	if err != nil {
		return empty, errUnavailable
	}
	rec, err := s.read(string(id))
	if err != nil {
		return empty, errUnavailable
	}
	r := rec.Receipt
	if rec.Routed == nil || r.State != "ISSUED" || r.Owner != ownerID || r.Module != req.Module || r.Serial != req.Serial || r.Leaf != req.Previous || r.Provisioner != s.cfg.Provisioner {
		return empty, errDenied
	}
	if err = s.verifyEvidence(rec); err != nil {
		return empty, err
	}
	return rec, nil
}

func (s *Service) verifyEvidence(rec record) error {
	if err := s.journal.verifyEvidence(rec); err != nil {
		return err
	}
	if rec.Routed == nil {
		if s.auth.UsesIssuerRuntime() {
			return errUnavailable
		}
		return nil
	}
	if !s.auth.UsesIssuerRuntime() {
		return errUnavailable
	}
	link := rec.Routed
	r := rec.Receipt
	if !link.Binding.Assignment.Valid() || link.Binding.Principal != raPrincipal(r) || link.Binding.Assignment.Authority.String() != s.identity {
		return errUnavailable
	}
	if r.Action == "REVOKE" {
		v := link.Revocation
		if v == nil || v.Leaf == (registry.Digest{}) || v.Actor == (registry.Digest{}) {
			return errUnavailable
		}
		if r.State == "REJECTED" {
			// The claim may already belong to a later, distinct operation.
			if r.Revision != 2 || r.Serial != rec.Reservation || r.Leaf != encoding.EncodeToString(v.Leaf[:]) || r.Reason != v.Reason ||
				(r.Rejection != string(authority.RARevocationClosed) && r.Rejection != string(authority.RARevocationOther)) {
				return errUnavailable
			}
			return nil
		}
		claim, err := s.store.GetBounded(table, revocationClaim(rec.Reservation), 128)
		if err != nil || string(claim) != r.ID {
			return errUnavailable
		}
		if r.State == "PENDING" {
			return nil
		}
		d, e := s.auth.ReadRARevocation(v.input(rec))
		if e != nil || d.Serial != r.Serial || encoding.EncodeToString(d.Fingerprint[:]) != r.Leaf || d.Request.Reason != r.Reason || d.Request.At.Format(time.RFC3339) != r.At {
			return errUnavailable
		}
		return nil
	}
	if link.Revocation != nil || link.Binding.Intent != raIntent(r) || link.Binding.Request != sha256.Sum256([]byte(r.Digest)) || encoding.EncodeToString(link.Binding.CSR[:]) != r.CSR {
		return errUnavailable
	}
	if r.State != "ISSUED" {
		return nil
	}
	result, err := s.auth.ReadRAResult(context.Background(), link.Binding, false)
	if err != nil || len(result.Chain) != len(r.Chain) || len(r.Chain) < 2 || r.Issuer != Fingerprint(result.Chain[1]) {
		return errUnavailable
	}
	for i, der := range result.Chain {
		if r.Chain[i] != encoding.EncodeToString(der) {
			return errUnavailable
		}
	}
	return nil
}

// A second operation must not engage for this same issuance while the
// first decision is durable but not yet reflected in the RA primary.
func revocationClaim(serial string) []byte { return []byte("ra1:revoke:" + serial) }

func (s *Service) revokeRouted(ctx context.Context, peer *x509.Certificate, prev *previous, req Request, a *authorization, rec record) (*Receipt, int, error) {
	v := &revocationIntent{Leaf: sha256.Sum256(prev.cert.Raw), Actor: sha256.Sum256(peer.Raw), Reason: req.Reason, At: time.Now().UTC().Truncate(time.Second), Expires: prev.cert.NotAfter}
	rec.Phase = engaged
	rec.Reservation = req.Serial
	rec.Routed = &routeEvidence{Binding: prev.route.Binding, Revocation: v}
	input := v.input(rec)
	rec.ApprovalHash = encoding.EncodeToString(input.Proof[:])
	committed := false
	err := s.auth.RevokeRA(ctx, input, func() error {
		if s.grant(Fingerprint(peer.Raw), req.Module, "REVOKE") != a.Owner {
			return errDenied
		}
		moveErr := s.move(nil, rec, func(tx *database.Tx) error {
			s.take(tx, peer, prev, a, rec)
			key := revocationClaim(req.Serial)
			tx.Cmp(table, key, nil)
			tx.Set(table, key, []byte(a.ID))
			return nil
		})
		committed = moveErr == nil
		return moveErr
	})
	if err != nil {
		if committed {
			if settleErr := s.settleAfterError(a.ID); settleErr != nil {
				return nil, 0, settleErr
			}
			return s.result(a.ID, "REVOKED", 200)
		}
		if errors.Is(err, authority.ErrRevocationDenied) || errors.Is(err, errDenied) {
			return nil, 0, errDenied
		}
		if errors.Is(err, errConflict) {
			return nil, 0, errConflict
		}
		return nil, 0, errUnavailable
	}
	if err = s.finishRevocation(rec); err != nil {
		return nil, 0, errUnavailable
	}
	if s.crl.IsEnabled() && s.crl.GenerateOnRevoke {
		if err = s.auth.PublishRAList(ctx, input); err != nil {
			out, status, e := s.result(a.ID, "REVOKED", 200)
			if e == nil {
				out.CRL = &Publication{State: "UNAVAILABLE", Observed: nowUTC()}
			}
			return out, status, e
		}
	}
	return s.result(a.ID, "REVOKED", 200)
}

func (s *Service) finishRevocation(rec record) error {
	v := rec.Routed.Revocation
	d, err := s.auth.ReadRARevocation(v.input(rec))
	if err != nil {
		return err
	}
	if d.Serial != rec.Reservation {
		return errUnavailable
	}
	done := rec
	done.Phase = complete
	r := &done.Receipt
	r.Revision++
	r.State = "REVOKED"
	r.Serial = d.Serial
	r.Leaf = encoding.EncodeToString(d.Fingerprint[:])
	r.At = v.At.Format(time.RFC3339)
	r.Reason = v.Reason
	data, err := json.Marshal(db.RevokedCertificateInfo{Serial: d.Serial, ProvisionerID: r.Provisioner, ReasonCode: v.Reason, RevokedAt: v.At, ExpiresAt: v.Expires, MTLS: true})
	if err != nil {
		return errUnavailable
	}
	leaf, err := s.store.GetBounded(certificates, []byte(d.Serial), MaxReceipt)
	if err != nil || Fingerprint(leaf) != r.Leaf {
		return errUnavailable
	}
	return s.move(&rec, done, func(tx *database.Tx) error {
		k := []byte(d.Serial)
		tx.Cmp(table, revocationClaim(d.Serial), []byte(r.ID))
		tx.Cmp(certificates, k, leaf)
		tx.Cmp(revoked, k, nil)
		tx.Set(revoked, k, data)
		return nil
	})
}

// Reconcile bounded batches before admission. Release the independent file
// before publishing any result. An unresolved operation stays engaged. This
// path has no invocation right and never replays authorization or signing.
func (s *Service) reconcileRoutes() error {
	var after []byte
	for {
		var batch []record
		err := s.withWitness(false, func(w database.TransactionalDB) error {
			return w.View(context.Background(), witnessLimits(), func(tx database.ReadTransaction) error {
				start := []byte("ra1:o:")
				limit := 32
				if after != nil {
					if _, err := tx.Get(table, after); err != nil {
						return errUnavailable
					}
					start = after
					limit++
				}
				previous := bytes.Clone(after)
				return tx.Scan(table, database.ScanOptions{Start: start, Limit: limit}, func(k, v []byte) (bool, error) {
					if bytes.Equal(k, previous) {
						return true, nil
					}
					if !bytes.HasPrefix(k, []byte("ra1:o:")) {
						return false, nil
					}
					raw, e := s.store.GetBounded(table, k, MaxReceipt)
					var rec record
					if e != nil || Fingerprint(raw) != string(v) || decodeRecord(raw, &rec) != nil || !bytes.Equal(k, operation(rec.Receipt.ID)) {
						return false, errUnavailable
					}
					batch = append(batch, rec)
					after = bytes.Clone(k)
					return true, nil
				})
			})
		})
		if err != nil {
			return err
		}
		for _, rec := range batch {
			if err = s.verifyEvidence(rec); err != nil {
				return err
			}
			if rec.Routed == nil || rec.Phase == complete {
				continue
			}
			if err = s.settleRoute(rec); err != nil {
				return err
			}
		}
		if len(batch) < 32 {
			return nil
		}
	}
}

// Journal records are written only by encode. Require the exact same
// bytes on read, including fixed-width digests, UUIDs and timestamps.
// The distinct HTTP schema still uses the strict wire decoder.
func decodeRecord(data []byte, out *record) error {
	var rec record
	if len(data) > MaxReceipt || json.Unmarshal(data, &rec) != nil {
		return errUnavailable
	}
	canonical, err := encode(rec)
	if err != nil || !bytes.Equal(canonical, data) {
		return errUnavailable
	}
	*out = rec
	return nil
}
