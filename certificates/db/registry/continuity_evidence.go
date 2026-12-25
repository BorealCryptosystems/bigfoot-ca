// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// Reconstruct the exact signed chain, independently of AKI uniqueness.
// A DN alone and a nonempty, possibly colliding AKI do not identify a key.
func continuityLeaf(chain Chain, leaf []byte, at time.Time) (*composite.RevocationTarget, error) {
	path := []*x509.Certificate{{Raw: leaf}}
	for i := len(chain.DER) - 1; i > 0; i-- {
		path = append(path, &x509.Certificate{Raw: chain.DER[i]})
	}
	return composite.VerifyRevocationTarget(path, []*x509.Certificate{{Raw: chain.DER[0]}}, at)
}

func continuityCert(chain Chain) (*x509.Certificate, identity.PublicKey, error) {
	cert, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
	const required = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if err != nil || !cert.IsCA || cert.KeyUsage&required != required {
		return nil, identity.PublicKey{}, ErrInvalid
	}
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, identity.PublicKey{}, ErrInvalid
	}
	return cert, key, nil
}

func (v *continuityReceipt) compareIssuers(source, target Chain) (identity.PublicKey, error) {
	old, oldKey, err := continuityCert(source)
	if err != nil {
		return identity.PublicKey{}, err
	}
	next, nextKey, err := continuityCert(target)
	if err != nil {
		return identity.PublicKey{}, err
	}
	previous, err := identity.ParseDN(old.RawSubject)
	if err != nil {
		return identity.PublicKey{}, ErrStore
	}
	name, err := identity.ParseDN(next.RawSubject)
	if err != nil || !name.Equal(previous) {
		return identity.PublicKey{}, ErrConflict
	}
	// A CA serial is qualified by the parent name as well.
	oldParent, err := identity.ParseDN(old.RawIssuer)
	if err != nil {
		return identity.PublicKey{}, ErrInvalid
	}
	newParent, err := identity.ParseDN(next.RawIssuer)
	if err != nil || oldParent.Equal(newParent) && old.SerialNumber.Cmp(next.SerialNumber) == 0 {
		return identity.PublicKey{}, ErrConflict
	}
	for _, chain := range []Chain{source, target} {
		for i, der := range chain.DER {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return identity.PublicKey{}, ErrInvalid
			}
			v.Until = earlier(v.Until, cert.NotAfter)
			if i == len(chain.DER)-1 && bytes.Equal(cert.Raw, next.Raw) {
				continue
			}
			key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
			if err != nil {
				return identity.PublicKey{}, ErrInvalid
			}
			shared, err := nextKey.SharesMaterial(key)
			if err != nil || shared {
				return identity.PublicKey{}, ErrConflict
			}
		}
	}
	if oldKey.Equal(nextKey) {
		return identity.PublicKey{}, ErrConflict
	}
	v.Name = previous.Digest()
	return oldKey, nil
}

func (s *Store) continuityUse(v continuityReceipt, key identity.PublicKey, position uint64) (Reservation, Result, Chain, error) {
	var reservation Reservation
	var result Result
	var chain Chain
	selector := sha256.Sum256(key.GuardMaterial())
	err := s.run(false, func(tx transaction) error {
		idx := s.config.index
		use, err := read[guardUse](tx, idx("guard-use", selector[:], number(position)))
		if err != nil || !validID(use.ID) || !slices.Contains(use.Selectors, selector) {
			return ErrStore
		}
		reservation, err = s.reservation(tx, use.ID)
		if err != nil {
			return ErrStore
		}
		expected, err := s.impactSelectors(tx, reservation, true)
		if err != nil || !slices.Equal(expected, use.Selectors) {
			return ErrStore
		}
		r := reservation.Request
		// The same CA may also occur as an ancestor of a different issuer.
		if r.Path.Generation != v.Source.Generation {
			return nil
		}
		if r.Publication != v.SourceScope {
			return ErrConflict
		}
		for _, k := range [][]byte{
			idx("issuer-serial", v.Name[:], []byte(r.Serial)),
			idx("qualified", v.Source.Generation[:], []byte(r.Serial)),
		} {
			id, err := read[uuid.UUID](tx, k)
			if err != nil || id != use.ID {
				return ErrStore
			}
		}
		result, err = s.result(tx, use.ID)
		if err == ErrMissing {
			return ErrUncertain
		}
		if err != nil {
			return err
		}
		chain, err = s.chain(tx, r.Path)
		return err
	})
	return reservation, result, chain, err
}

// The order is the durable order of key uses, including reservations. The
// counter is compared again in the registration transaction. An unfinished
// issuance cannot disappear from the inventory by lacking a receipt.
func (s *Store) continuityHistory(v *continuityReceipt, key identity.PublicKey, target Chain, oldList []byte, h CRLStatus, limit uint16) (Digest, error) {
	err := s.run(false, func(tx transaction) error {
		g, err := s.guard(tx, key)
		if err != nil {
			return err
		}
		if g.Count == 0 || g.Count > uint64(limit) || g.Version != 0 || !bytes.Equal(g.Owner, key.Canonical()) {
			return ErrConflict
		}
		v.Uses = g.Count
		return nil
	})
	if err != nil {
		return Digest{}, err
	}
	var sample Digest
	var decisions uint64
	for i := uint64(1); i <= v.Uses; i++ {
		res, result, chain, err := s.continuityUse(*v, key, i)
		if err != nil {
			return Digest{}, err
		}
		if res.Request.Path.Generation != v.Source.Generation {
			continue
		}
		v.Issuances++
		cert, err := x509.ParseCertificate(result.Leaf)
		if err != nil || !slices.Equal(cert.CRLDistributionPoints, []string{h.Policy.IDP}) ||
			cert.SerialNumber.String() != res.Request.Serial || !bytes.Equal(cert.RawSubjectPublicKeyInfo, res.Request.SPKI) ||
			sha256.Sum256(cert.RawTBSCertificate) != res.Request.TBSHash {
			return Digest{}, ErrConflict
		}
		leaf, err := continuityLeaf(chain, result.Leaf, v.Checked)
		if err != nil {
			return Digest{}, ErrConflict
		}
		if _, err = continuityLeaf(target, result.Leaf, v.Checked); err == nil {
			return Digest{}, ErrConflict
		}
		pub, err := leaf.CheckPublication(oldList, v.Checked, nil)
		if err != nil || pub.DistributionPoint != h.Policy.IDP || pub.Number != h.Published.Number {
			return Digest{}, ErrConflict
		}
		d, err := s.Revocation(res.ID)
		if err == nil {
			if !pub.Present || d.Fingerprint != result.Fingerprint || d.Serial != res.Request.Serial ||
				d.Scope != h.Scope || d.Sequence > h.Published.Covered {
				return Digest{}, ErrConflict
			}
			decisions++
		} else if err != ErrMissing || pub.Present {
			return Digest{}, ErrConflict
		}
		v.Inventory = sha256.Sum256(encode(v.Inventory[:], res.ID[:], res.Request.Path.Chain[:], []byte(res.Request.Serial), result.Fingerprint[:]))
		if sample == (Digest{}) && v.Checked.Before(cert.NotAfter) {
			sample = result.Fingerprint
			v.Until = earlier(v.Until, cert.NotAfter)
		}
	}
	if !present(sample) || decisions != h.Sequence {
		return Digest{}, ErrConflict
	}
	return sample, nil
}

func (s *Store) continuityEvidence(p *continuityPlan, req ContinuityRequest, proof ContinuityProof, target Chain) error {
	v := &p.receipt
	source, err := s.LoadPath(v.Source)
	if err != nil {
		return err
	}
	if ok, err := s.CheckParent(v.Source, v.Checked); err != nil || !ok {
		return ErrConflict
	}
	if len(source.DER) > 1 {
		prev, _, err := s.ParentStatus(v.Source)
		if err != nil || prev.Revoked {
			return ErrConflict
		}
		v.SourceParent = prev.Fingerprint
	}
	key, err := v.compareIssuers(source, target)
	if err != nil {
		return err
	}
	h, err := s.CRLStatus(v.SourceScope)
	if err != nil {
		return err
	}
	if h.Policy.Owner != v.Source || h.Change != v.SourceChange || h.Phase != CRLOpen || h.Pending != nil ||
		h.Published.Number == "" || h.Published.Number != h.Reserved || h.Published.Covered != h.Sequence {
		return ErrConflict
	}
	prior, err := s.PublishedCRL(v.SourceScope, v.Checked)
	if err != nil {
		return err
	}
	old, err := x509.ParseRevocationList(prior)
	if err != nil || sha256.Sum256(prior) != h.Published.Fingerprint {
		return ErrStore
	}
	v.Until = earlier(v.Until, old.NextUpdate)
	if err = s.run(false, func(tx transaction) error {
		writer, err := read[CRLReservation](tx, s.config.index("crl-reservation", h.Scope[:], []byte(h.Published.Number)))
		if err != nil || writer.Producer != proof.PreviousWriter {
			return ErrConflict
		}
		return nil
	}); err != nil {
		return err
	}
	sample, err := s.continuityHistory(v, key, target, prior, h, req.MaxUses)
	if err != nil {
		return err
	}
	v.Sample = sample
	if v.Uses != proof.SourceUses {
		return ErrConflict
	}
	if err = s.continuityTrial(v, source, target, h, proof, prior); err != nil {
		return err
	}
	return v.checkReadings(req.Clients, proof.Readings, h, sample)
}

func (s *Store) continuityTrial(v *continuityReceipt, source, target Chain, h CRLStatus, proof ContinuityProof, previous []byte) error {
	sample, err := x509.ParseCertificate(proof.TrialLeaf)
	if err != nil || !validSerial(sample.SerialNumber.String()) || !v.Checked.Before(sample.NotAfter) ||
		!slices.Equal(sample.CRLDistributionPoints, []string{v.Policy.IDP}) {
		return ErrInvalid
	}
	v.TrialSerial = sample.SerialNumber.String()
	v.Until = earlier(v.Until, sample.NotAfter)
	leaf, err := continuityLeaf(target, proof.TrialLeaf, v.Checked)
	if err != nil {
		return ErrConflict
	}
	if _, err = continuityLeaf(source, proof.TrialLeaf, v.Checked); err == nil {
		return ErrConflict
	}
	list, err := composite.VerifyIssuerCRL(target.DER[len(target.DER)-1], proof.TrialCRL, v.Policy.IDP, v.Checked)
	if err != nil || list.ThisUpdate.After(v.Checked) || !validSerial(list.Number.String()) {
		return ErrConflict
	}
	v.Until = earlier(v.Until, list.NextUpdate)
	pub, err := leaf.CheckPublication(proof.TrialCRL, v.Checked, nil)
	if err != nil || pub.Present || pub.DistributionPoint != v.Policy.IDP {
		return ErrConflict
	}
	if _, err = leaf.CheckPublication(previous, v.Checked, nil); err == nil {
		return ErrConflict
	}
	if v.Mode == PartitionedLists {
		if list.Number.String() != "1" || len(list.RevokedCertificateEntries) != 0 {
			return ErrConflict
		}
		return nil
	}
	next, err := h.NextNumber()
	if err != nil || list.Number.String() != next {
		return ErrConflict
	}
	return s.matchCRL(CRLReservation{
		Scope: h.Scope, Number: next, Sequence: h.Sequence, Decisions: h.Decisions,
		TBSHash: sha256.Sum256(list.RawTBSRevocationList),
	}, list)
}

// Every required client must have observed both populations, including
// the historical aliases. Do not treat two different URLs as a partition.
func (v continuityReceipt) checkReadings(clients []Digest, records []ContinuityReading, h CRLStatus, sample Digest) error {
	type observation struct {
		client Digest
		url    string
		leaf   Digest
	}
	expected := make(map[observation]Digest)
	for _, client := range clients {
		for _, u := range h.Policy.urls() {
			expected[observation{client, u, sample}] = h.Published.Fingerprint
		}
		for _, u := range v.Policy.urls() {
			expected[observation{client, u, v.TrialLeaf}] = v.TrialList
		}
	}
	if len(expected) != len(records) {
		return ErrConflict
	}
	for _, rec := range records {
		if len(rec.URL) > 2048 || rec.Candidate != v.Candidate || !present(rec.Report) {
			return ErrInvalid
		}
		k := observation{rec.Client, rec.URL, rec.Leaf}
		accepted, ok := expected[k]
		if !ok || accepted != rec.Accepted || rec.Rejected == rec.Accepted ||
			rec.Rejected != h.Published.Fingerprint && rec.Rejected != v.TrialList {
			return ErrConflict
		}
		delete(expected, k)
	}
	return nil
}
