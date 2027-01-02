// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"

	"github.com/google/uuid"
)

// ByLeaf resolves an authenticated leaf by its exact DER, even if two
// generations used the same serial. This local lookup grants no rights.
// The caller must authenticate the holder and check status and policy.
func (s *Store) ByLeaf(der []byte) (Reservation, error) {
	if len(der) == 0 || len(der) > maxDER {
		return Reservation{}, ErrInvalid
	}
	v, raw, err := s.ByFingerprint(sha256.Sum256(der))
	if err != nil {
		return Reservation{}, err
	}
	if !bytes.Equal(raw, der) {
		return Reservation{}, ErrStore
	}
	return v, nil
}

// ByFingerprint resolves a local leaf for holder proof validation. The
// returned public DER belongs to the caller. This grants no rights.
func (s *Store) ByFingerprint(fingerprint Digest) (Reservation, []byte, error) {
	var v Reservation
	var raw []byte
	err := s.run(false, func(tx transaction) error {
		id, err := read[uuid.UUID](tx, s.config.index("issued-der", fingerprint[:]))
		if err != nil {
			return err
		}
		result, err := s.result(tx, id)
		if err != nil {
			return err
		}
		if result.Fingerprint != fingerprint || sha256.Sum256(result.Leaf) != fingerprint {
			return ErrStore
		}
		raw = result.Leaf
		v, err = s.reservation(tx, id)
		return err
	})
	if err != nil {
		return Reservation{}, nil, err
	}
	return v, raw, nil
}

// AssignSuccessor fixes a native renewal or rekey to the authenticated
// predecessor's generation. The current default is never consulted. The
// adapter supplies the original principal and a digest of the full request
// after checking holder proof. Only a rekey carries a verified CSR digest.
func (g *Guard) AssignSuccessor(ctx context.Context, s *Store, expected Revision, prior uuid.UUID, op Operation, req Selection) (Assignment, error) {
	if ctx == nil || !g.registered(s) || s.importing || !validID(prior) ||
		req.Protocol != Native || !validProvisioner(req.Provisioner) || !present(req.Intent) || !present(req.Principal) ||
		!present(req.RequestHash) || req.Selector != nil || req.SignedSelector != nil || req.GroupSelector != nil || req.SignedGroupSelector != nil || present(req.SignedCSRHash) ||
		(op != Renew && op != Rekey) || (op == Rekey) != present(req.CSRHash) {
		return Assignment{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Assignment{}, err
	}
	v, err := s.Issuance(prior)
	if err != nil {
		return Assignment{}, err
	}
	r := v.Request
	if r.Protocol != Native || r.Principal != req.Principal || r.Provisioner != sha256.Sum256([]byte(req.Provisioner)) {
		return Assignment{}, ErrMissing
	}
	k := routingKey{Protocol: Native, Provisioner: req.Provisioner, Intent: req.Intent, Principal: req.Principal,
		RequestHash: req.RequestHash, CSRHash: req.CSRHash, Explicit: r.Path.Generation, Previous: prior, Operation: op, Population: r.Assignment.Population}
	var result Assignment
	var found bool
	err = s.run(false, func(tx transaction) error {
		var e error
		result, found, e = s.previousRoute(tx, k)
		if e != nil || found {
			return e
		}
		if _, e = s.result(tx, prior); e != nil {
			return e
		}
		return s.checkEffectRevocation(tx, Reservation{Request: Request{Previous: prior, Operation: op, Protocol: Native}})
	})
	if err != nil || found {
		return result, err
	}
	return g.assign(ctx, s, expected, k, nil)
}
