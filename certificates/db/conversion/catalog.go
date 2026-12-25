// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// Reference derives a path identity without granting trust. Convert will
// independently verify every signature and the operator-pinned anchor.
func (i Issuer) Reference() (registry.Path, error) {
	if i.Generation == uuid.Nil || len(i.Chain) == 0 || len(i.Chain) > composite.MaxTransportCertificates-1 ||
		composite.CheckTransportChain(i.Chain) != nil || sha256.Sum256(i.Chain[0]) != i.Anchor {
		return registry.Path{}, registry.ErrInvalid
	}
	h := sha256.New()
	var version registry.Digest
	for _, raw := range i.Chain {
		version = sha256.Sum256(raw)
		h.Write(version[:])
	}
	return registry.Path{Generation: i.Generation, Version: version, Chain: registry.Digest(h.Sum(nil))}, nil
}

func (j *importJob) register(s *registry.Store) error {
	retired := make(map[registry.Digest]bool)
	for index, i := range j.plan.Issuers {
		expected, err := i.Reference()
		if err != nil {
			return err
		}
		if _, exists := j.paths[expected]; exists {
			return ErrUnresolved
		}
		if index == 0 && j.snap.IssuerHash != (registry.Digest{}) && expected.Version != j.snap.IssuerHash {
			return ErrUnresolved
		}
		if err = s.PinAnchor(i.Chain[0], i.Anchor, i.At); err != nil {
			return err
		}
		p, err := s.RegisterPath(i.Generation, i.KeyRef, i.Anchor, i.Chain[1:], i.At)
		if err != nil || p != expected {
			return ErrUnresolved
		}
		cert, err := x509.ParseCertificate(i.Chain[len(i.Chain)-1])
		if err != nil {
			return ErrUnresolved
		}
		key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		if v, ok := j.snap.Retired[key]; ok && v == expected.Version && !retired[key] {
			if err = s.ImportRevocationOnly(p, key); err != nil {
				return err
			}
			retired[key] = true
		}
		// Only the first version of a generation defines its publication.
		// Every earlier path uses that same explicit scope.
		if current, ok := j.owners[p.Generation]; ok {
			if i.Bound != "" || i.IDP != "" || len(i.Aliases) != 0 {
				return ErrUnresolved
			}
			j.paths[p] = j.paths[current]
			continue
		}
		scope, err := s.RegisterCRLScope(registry.CRLScope{Owner: p, IDP: i.IDP, Aliases: i.Aliases})
		if err != nil {
			return err
		}
		j.owners[p.Generation] = p
		j.paths[p] = scope
	}
	if len(retired) != len(j.snap.Retired) {
		return ErrUnresolved
	}
	return nil
}

func (j *importJob) operations(s *registry.Store, create bool) (map[string]ra.Receipt, error) {
	issued := make(map[string]ra.Receipt)
	for _, rec := range j.snap.RA {
		if rec.Authority != j.plan.Authority.String() || rec.ID == "" {
			return nil, ErrUnresolved
		}
		key := sha256.Sum256([]byte(rec.ID))
		switch rec.State {
		case "ISSUED":
			if _, duplicate := issued[rec.Serial]; duplicate || len(rec.Chain) < 2 ||
				ra.Fingerprint(j.snap.Certificates[rec.Serial]) != rec.Leaf {
				return nil, ErrUnresolved
			}
			issued[rec.Serial] = rec
		case "REVOKED":
			rev, ok := j.snap.Revocations[rec.Serial]
			if !ok || rev.ReasonCode != rec.Reason || ra.Fingerprint(j.snap.Certificates[rec.Serial]) != rec.Leaf {
				return nil, ErrUnresolved
			}
		case "REJECTED":
			if rec.Rejection == "" {
				return nil, ErrUnresolved
			}
		default:
			return nil, ErrUnresolved
		}
		if err := archive(s, registry.OperationArchive, key, rec, create); err != nil {
			return nil, err
		}
	}
	return issued, nil
}

func matchReceipt(s *registry.Store, r registry.Request, rec ra.Receipt, leaf []byte) error {
	chain, err := s.LoadPath(r.Path)
	if err != nil || len(rec.Chain) > len(chain.DER)+1 || len(rec.Chain) < len(chain.DER) ||
		rec.Issuer != ra.Fingerprint(chain.DER[len(chain.DER)-1]) || sha256.Sum256([]byte(rec.Provisioner)) != r.Provisioner {
		return ErrUnresolved
	}
	for n, encoded := range rec.Chain {
		raw := leaf
		if n > 0 {
			raw = chain.DER[len(chain.DER)-n]
		}
		if base64.RawURLEncoding.EncodeToString(raw) != encoded {
			return ErrUnresolved
		}
	}
	return nil
}

func (j *importJob) importLeaves(ctx context.Context, s *registry.Store) error {
	ops, err := j.operations(s, true)
	if err != nil {
		return err
	}
	for _, binding := range j.plan.Leaves {
		if err := ctx.Err(); err != nil {
			return err
		}
		serial := binding.Serial
		der, ok := j.snap.Certificates[serial]
		if !ok || sha256.Sum256(der) != binding.Fingerprint || binding.Evidence == (registry.Digest{}) {
			return ErrUnresolved
		}
		if _, duplicate := j.bySerial[serial]; duplicate {
			return ErrUnresolved
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || !bytes.Equal(cert.Raw, der) {
			return ErrUnresolved
		}
		meta := j.snap.Metadata[serial]
		if meta.Provisioner == nil || meta.Provisioner.ID == "" {
			return ErrUnresolved
		}
		scope, ok := j.paths[binding.Path]
		if !ok {
			return ErrUnresolved
		}
		for _, endpoint := range cert.CRLDistributionPoints {
			found, err := s.CRLForURL(endpoint)
			if err != nil || found != scope {
				return ErrUnresolved
			}
		}
		req := registry.Request{
			Protocol: registry.Native, Operation: binding.Operation, Previous: binding.Previous,
			Principal: binding.Principal, Provisioner: sha256.Sum256([]byte(meta.Provisioner.ID)),
			Profile: binding.Profile, Proof: binding.Evidence, Intent: binding.Fingerprint,
			RequestHash: binding.Evidence, TBSHash: sha256.Sum256(cert.RawTBSCertificate),
			SPKI: cert.RawSubjectPublicKeyInfo, Path: binding.Path, Serial: serial,
			Publication: scope, Revision: j.config.Revision,
		}
		rec, hasRA := ops[serial]
		order, account, provisioner, hasOrder := j.snap.Orders.byLeaf(binding.Fingerprint)
		if hasOrder {
			if hasRA || provisioner != req.Provisioner || account != binding.Principal {
				return ErrUnresolved
			}
			req.Protocol = registry.ACME
			req.Account = account
			req.Order = order
			req.Intent = order
		} else if hasRA {
			if matchReceipt(s, req, rec, der) != nil || binding.Principal != sha256.Sum256([]byte(rec.Owner)) {
				return ErrUnresolved
			}
			req.Protocol = registry.RA
			req.Intent = sha256.Sum256([]byte(rec.ID))
			delete(ops, serial)
		} else if meta.RaInfo != nil || slices.Contains([]string{"ACME", "RA"}, meta.Provisioner.Type) {
			return ErrUnresolved
		}
		if err = s.Import(binding.ID, req, der, binding.At); err != nil {
			return err
		}
		j.issued[binding.Fingerprint] = binding.Path
		j.bySerial[serial] = binding
	}
	if len(ops) != 0 {
		return ErrUnresolved
	}
	return nil
}
