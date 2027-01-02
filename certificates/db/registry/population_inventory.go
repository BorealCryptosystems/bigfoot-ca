// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// Resolve accepts the stable canonical ID or the current exact name.
func (c PopulationCatalog) Resolve(selector string) (CertificateGroup, error) {
	if id, err := uuid.Parse(selector); err == nil && id.String() == selector {
		return c.group(id)
	}
	return c.named(selector)
}

// Rules returns the policy and authority restrictions applicable to g.
func (c PopulationCatalog) Rules(g CertificateGroup) decision.PopulationRules { return c.rules(g) }

func (s *Store) inventoryIssuers(base PopulationRevision) ([]IssuerSpec, error) {
	var issuers []IssuerSpec
	err := s.run(false, func(tx transaction) error {
		cur, err := s.populationHead(tx)
		if err != nil {
			return err
		}
		if cur != base {
			return ErrConflict
		}
		_, p, err := s.active(tx)
		issuers = p.Spec.Issuers
		return err
	})
	return issuers, err
}

// PopulationGenerations lists the generations known to the current issuer plan.
func (s *Store) PopulationGenerations(base PopulationRevision) ([]string, error) {
	issuers, err := s.inventoryIssuers(base)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(issuers))
	for _, i := range issuers {
		if usableForBinding(i.State) {
			ids = append(ids, i.Path.Generation.String())
		}
	}
	return ids, nil
}

// PopulationSignerAndPath resolves the public target chain for simulation.
// Both revisions must remain the ones used to read the predecessor.
func (s *Store) PopulationSignerAndPath(base PopulationRevision, expected Revision, generation uuid.UUID) (decision.Algorithm, []decision.CryptoUse, error) {
	var signer decision.Algorithm
	var uses []decision.CryptoUse
	err := s.run(false, func(tx transaction) error {
		cur, err := s.populationHead(tx)
		if err != nil {
			return err
		}
		if cur != base {
			return ErrConflict
		}
		rev, p, err := s.active(tx)
		if err != nil {
			return err
		}
		if rev != expected {
			return ErrConflict
		}
		for _, i := range p.Spec.Issuers {
			if i.Path.Generation != generation || !usableForBinding(i.State) {
				continue
			}
			chain, err := s.chain(tx, i.Path)
			if err != nil {
				return err
			}
			uses, err = pathUses(chain)
			if err != nil {
				return err
			}
			signer = i.Profile
			return nil
		}
		return ErrMissing
	})
	return signer, uses, err
}

// WalkInventory enumerates committed local results inside one NoSQL read.
// visit may inspect the public receipt but must not reenter the store.
func (s *Store) WalkInventory(ctx context.Context, base PopulationRevision, visit func(CertificateMembership, decision.InventoryRow) error) error {
	if ctx == nil || visit == nil {
		return ErrInvalid
	}
	return s.run(false, func(tx transaction) error {
		head, c, err := s.administrativeGroups(tx)
		if err != nil {
			return err
		}
		if head != base {
			return ErrConflict
		}
		_, p, err := s.active(tx)
		if err != nil {
			return err
		}
		_, expected, err := s.memberSnapshot(ctx, tx, head)
		if err != nil {
			return err
		}
		publications := make(map[Digest]inventoryPublication)
		var n uint64
		err = s.walkMembers(ctx, tx, head, Digest{}, func(m CertificateMembership) error {
			n++
			if m.Historical {
				return nil
			}
			row, err := s.inventoryRow(tx, m, c, p, publications)
			if err != nil {
				return err
			}
			return visit(m, row)
		})
		if err == nil && n != expected {
			return ErrStore
		}
		return err
	})
}

func (s *Store) inventoryRow(tx transaction, m CertificateMembership, c PopulationCatalog, p Proposal, publications map[Digest]inventoryPublication) (decision.InventoryRow, error) {
	var row decision.InventoryRow
	v, err := s.reservation(tx, m.Issuance)
	if err != nil {
		return row, err
	}
	req := v.Request
	r, err := s.result(tx, m.Issuance)
	if err != nil || r.Fingerprint != m.Fingerprint {
		return row, ErrStore
	}
	row.DER = r.Leaf
	row.Subject, err = subjectAlgorithm(req.SPKI)
	if err != nil {
		return row, ErrStore
	}
	row.Authority = c.Authority.String()
	row.Protocol = string(req.Protocol)
	row.Generation = req.Path.Generation.String()
	row.Issuer = hex.EncodeToString(req.Path.Version[:])
	row.Path = hex.EncodeToString(req.Path.Chain[:])
	row.Group = m.Current.String()
	row.Origin = m.Assigned.String()
	row.ReturnOrigin = m.Origin.String()
	g, err := c.group(m.Current)
	if err != nil {
		return row, err
	}
	row.GroupName = g.Name
	row.Rules = c.rules(g)
	assigned, err := c.group(m.Assigned)
	if err != nil {
		return row, err
	}
	row.OriginName = assigned.Name
	origin, err := c.group(m.Origin)
	if err != nil {
		return row, err
	}
	row.ReturnOriginName = origin.Name
	for _, b := range p.Spec.Bindings {
		if b.Protocol == req.Protocol && sha256.Sum256([]byte(b.Provisioner)) == req.Provisioner {
			row.Provisioner = b.Provisioner
			break
		}
	}
	if row.Provisioner == "" && req.Assignment.Valid() {
		old, err := s.proposal(tx, req.Assignment.Revision.Candidate)
		if err != nil {
			return row, err
		}
		for _, b := range old.Spec.Bindings {
			if b.Protocol == req.Protocol && sha256.Sum256([]byte(b.Provisioner)) == req.Provisioner {
				row.Provisioner = b.Provisioner
				break
			}
		}
	}
	row.Incomplete = row.Provisioner == ""
	chain, err := s.chain(tx, req.Path)
	if err != nil || len(chain.DER) == 0 {
		return row, ErrStore
	}
	row.Uses, err = pathUses(chain)
	if err != nil {
		return row, err
	}
	signer, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
	if err != nil {
		return row, ErrStore
	}
	row.Signer, err = subjectAlgorithm(signer.RawSubjectPublicKeyInfo)
	if err != nil {
		return row, ErrStore
	}
	e, err := s.effect(tx, v)
	if err != nil {
		return row, err
	}
	row.IssuedAt = e.ResultObservedAt
	_, err = s.crlDecision(tx, m.Issuance)
	if err != nil && err != ErrMissing {
		return row, err
	}
	row.Revoked = err == nil
	ownerScope, err := read[Digest](tx, s.config.index("crl-owner", req.Path.Generation[:]))
	if err == ErrMissing {
		if requireAbsent(tx, s.config.index("crl-head", req.Publication[:])) != nil {
			return row, ErrStore
		}
		return row, nil
	}
	if err != nil || ownerScope != req.Publication {
		return row, ErrStore
	}
	pub, ok := publications[req.Publication]
	if !ok {
		pub, err = s.inventoryCRL(tx, req.Publication)
		if err != nil {
			return row, err
		}
		publications[req.Publication] = pub
	}
	if pub.fingerprint != "" {
		row.CRLIdentifier = pub.fingerprint
		row.Uses = append(row.Uses, pub.use)
	}
	return row, nil
}

// Cache only confirmed public metadata, once per scope and read snapshot.
// A shared CRL can be signed by a successor of the original leaf issuer.
type inventoryPublication struct {
	fingerprint string
	use         decision.CryptoUse
}

// inventoryCRL identifies the last confirmed publication. Its presence
// describes a dependency, not freshness or proof of revocation coverage.
func (s *Store) inventoryCRL(tx transaction, scope Digest) (inventoryPublication, error) {
	var empty inventoryPublication
	h, err := s.crlHead(tx, scope)
	if err != nil {
		return empty, ErrStore
	}
	pub := h.Published
	if !present(pub.Fingerprint) {
		return empty, nil
	}
	proof, err := read[CRLProof](tx, s.config.index("crl-proof", scope[:], []byte(pub.Number)))
	if err != nil || proof != pub {
		return empty, ErrStore
	}
	chain, err := s.chain(tx, pub.Owner)
	if err != nil || len(chain.DER) == 0 {
		return empty, ErrStore
	}
	signer, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
	if err != nil {
		return empty, ErrStore
	}
	profile, err := subjectAlgorithm(signer.RawSubjectPublicKeyInfo)
	if err != nil {
		return empty, ErrStore
	}
	der, err := s.loadList(tx, pub.Fingerprint)
	if err != nil {
		return empty, ErrStore
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil || list.Number == nil || list.Number.String() != pub.Number || !list.ThisUpdate.Equal(pub.ThisUpdate) || !list.NextUpdate.Equal(pub.NextUpdate) {
		return empty, ErrStore
	}
	hash := signatureHash(list.SignatureAlgorithm)
	if hash == "" && publicationHash(profile) == "none" {
		hash = "none"
	}
	return inventoryPublication{
		fingerprint: hex.EncodeToString(pub.Fingerprint[:]),
		use: decision.CryptoUse{
			Role: decision.CRLSignature, Algorithm: profile,
			Hash: hash, Generation: pub.Owner.Generation.String(),
		},
	}, nil
}
