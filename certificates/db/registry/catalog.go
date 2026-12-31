// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// Path identifies the exact signing certificate and its ancestry independently
// of the generation. The path hash covers the anchor and every DER reference.
type Path struct {
	Generation uuid.UUID
	Version    Digest
	Chain      Digest
}

type generation struct {
	Key    []byte
	Name   []byte
	KeyRef Digest
}

type pathRecord struct {
	Generation   uuid.UUID
	Certificates []Digest
}

// Chain contains owned DER, ordered from the pinned trust anchor to the
// selected issuer inclusive. Loading a historical chain grants no trust.
type Chain struct {
	DER    [][]byte
	KeyRef Digest
}

func pathOptions(at time.Time) composite.ChainOptions {
	return composite.ChainOptions{
		Time: at, Purpose: x509.ExtKeyUsageAny, DERLimits: derLimits(),
		MaxCertificates: composite.MaxTransportCertificates, MaxCRLs: 1,
		MaxNameWork: 10000, MaxPolicyWork: 10000,
	}
}

func immutableBytes(tx transaction, k, der []byte) error {
	current, err := tx.get(k)
	if err == ErrMissing {
		if tx.set(k, der) != nil {
			return ErrStore
		}
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(current, der) {
		return ErrConflict
	}
	return nil
}

func requireAbsent(tx transaction, index []byte) error {
	_, err := tx.get(index)
	switch err {
	case nil:
		return ErrConflict
	case ErrMissing:
		return nil
	default:
		return err
	}
}

// Reserve every CA component, including the offline ancestors. Prevent both
// promotion of a previously used subject and later reuse in a leaf.
func (s *Store) protectCA(tx transaction, key identity.PublicKey) error {
	if err := s.guardCA(tx, key); err != nil {
		return err
	}
	for _, part := range append(key.Components(), key) {
		hash := part.Digest()
		if err := requireAbsent(tx, s.config.index("head", []byte("subject"), hash[:])); err != nil {
			return err
		}
		if err := immutableBytes(tx, s.config.index("ca-material", hash[:]), part.Canonical()); err != nil {
			return err
		}
	}
	return nil
}

// PinAnchor stores a trusted public certificate only after comparison with
// the independently authenticated fingerprint. A presented path cannot
// implicitly add its own anchor. This archive does not select active trust.
func (s *Store) PinAnchor(der []byte, expected Digest, at time.Time) error {
	if at.IsZero() || !present(expected) || len(der) > maxDER || sha256.Sum256(der) != expected ||
		composite.ValidateMixedTrustAnchor(der, at, derLimits()) != nil {
		return ErrInvalid
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ErrInvalid
	}
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		if err := s.protectCA(tx, key); err != nil {
			return err
		}
		return immutableBytes(tx, s.config.index("anchor", expected[:]), der)
	})
}

func chainDigest(refs []Digest) Digest {
	h := sha256.New()
	for _, ref := range refs {
		h.Write(ref[:])
	}
	var d Digest
	copy(d[:], h.Sum(nil))
	return d
}

func fetchDER(tx transaction, key []byte, want Digest) ([]byte, error) {
	data, err := tx.get(key)
	if err != nil {
		return nil, err
	}
	if len(data) > maxDER || sha256.Sum256(data) != want {
		return nil, ErrStore
	}
	return data, nil
}

// RegisterPath archives an already approved issuer. Intermediates are
// supplied from the anchor's child to the signing CA. A cryptographically
// verified path is necessary but not sufficient to activate the issuer.
// The first generation must match enrollment. A new generation cannot
// take a reserved DN merely by choosing another ID or key reference.
func (s *Store) RegisterPath(id uuid.UUID, keyRef, anchor Digest, intermediates [][]byte, at time.Time) (Path, error) {
	return s.registerPath(id, keyRef, anchor, intermediates, at, nil)
}

func (s *Store) registerPath(id uuid.UUID, keyRef, anchor Digest, intermediates [][]byte, at time.Time, continuity *continuityPlan) (Path, error) {
	var zero Path
	if !validID(id) || !present(keyRef) || !present(anchor) || at.IsZero() ||
		len(intermediates) > composite.MaxTransportCertificates-2 {
		return zero, ErrInvalid
	}
	idx := s.config.index
	var root []byte
	err := s.run(false, func(tx transaction) error {
		var err error
		root, err = fetchDER(tx, idx("anchor", anchor[:]), anchor)
		return err
	})
	if err != nil {
		return zero, err
	}
	chain := append([][]byte{root}, intermediates...)
	if composite.CheckTransportChain(chain) != nil {
		return zero, ErrInvalid
	}
	certs, err := composite.VerifyMixedIssuerChain(root, intermediates, pathOptions(at))
	if err != nil || len(certs) != len(chain) {
		return zero, ErrInvalid
	}
	keys := make([]identity.PublicKey, len(certs))
	for i, cert := range certs {
		keys[i], err = identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return zero, ErrInvalid
		}
	}
	issuer := certs[len(certs)-1]
	dn, err := identity.ParseDN(issuer.RawSubject)
	if err != nil {
		return zero, ErrInvalid
	}
	key := keys[len(keys)-1]

	refs := make([]Digest, len(chain))
	for i, der := range chain {
		refs[i] = sha256.Sum256(der)
		if slices.Contains(refs[:i], refs[i]) {
			return zero, ErrInvalid
		}
	}
	path := Path{Generation: id, Version: refs[len(refs)-1], Chain: chainDigest(refs)}
	err = s.run(true, func(tx transaction) error {
		if _, err := fetchDER(tx, idx("anchor", anchor[:]), anchor); err != nil {
			return ErrStore
		}
		for _, part := range keys {
			if err := s.protectCA(tx, part); err != nil {
				return err
			}
		}
		if continuity != nil {
			if err := s.claimContinuity(tx, *continuity, path, keyRef, key, dn); err != nil {
				return err
			}
		} else {
			name, err := s.reserveGeneration(tx, id, keyRef, issuer.RawSubjectPublicKeyInfo, key, dn, uuid.Nil)
			if err != nil {
				return err
			}
			if name != nil {
				if err := insert(tx, name, id); err != nil {
					return err
				}
			}
		}
		if err := s.bindResponse(tx, path); err != nil {
			return err
		}
		for i, der := range chain {
			if err := immutableBytes(tx, idx("certificate", refs[i][:]), der); err != nil {
				return err
			}
		}
		if err := immutableBytes(tx, idx("version", path.Version[:]), encode(id[:])); err != nil {
			return err
		}
		record := pathRecord{Generation: id, Certificates: refs}
		k := idx("chain", path.Chain[:])
		current, err := read[pathRecord](tx, k)
		if err == ErrMissing {
			return insert(tx, k, record)
		}
		if err != nil {
			return err
		}
		if current.Generation != id || !slices.Equal(current.Certificates, refs) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	return path, nil
}

func (s *Store) chain(tx transaction, p Path) (Chain, error) {
	var empty Chain
	idx := s.config.index
	rec, err := read[pathRecord](tx, idx("chain", p.Chain[:]))
	if err != nil {
		return empty, err
	}
	refs := rec.Certificates
	if len(refs) == 0 || len(refs) > composite.MaxTransportCertificates-1 || chainDigest(refs) != p.Chain {
		return empty, ErrStore
	}
	if rec.Generation != p.Generation || refs[len(refs)-1] != p.Version {
		return empty, ErrConflict
	}
	owner, err := tx.get(idx("version", p.Version[:]))
	fields, decodeErr := decode(owner, 1)
	if err != nil || decodeErr != nil || !bytes.Equal(fields[0], p.Generation[:]) {
		return empty, ErrStore
	}
	g, err := read[generation](tx, idx("generation", p.Generation[:]))
	if err != nil || !present(g.KeyRef) {
		return empty, ErrStore
	}
	chain := Chain{KeyRef: g.KeyRef}
	total := 0
	for _, ref := range refs {
		der, err := fetchDER(tx, idx("certificate", ref[:]), ref)
		if err != nil || len(der) > composite.MaxTransportChainDERBytes-total {
			return empty, ErrStore
		}
		total += len(der)
		chain.DER = append(chain.DER, der)
	}
	root, err := fetchDER(tx, idx("anchor", refs[0][:]), refs[0])
	if err != nil || !bytes.Equal(root, chain.DER[0]) {
		return empty, ErrStore
	}
	return chain, nil
}

// LoadPath returns the original bytes even when another version is current.
func (s *Store) LoadPath(p Path) (Chain, error) {
	var chain Chain
	err := s.run(false, func(tx transaction) error {
		var err error
		chain, err = s.chain(tx, p)
		return err
	})
	if err != nil {
		return Chain{}, err
	}
	return chain, nil
}

// reserveGeneration protects the identity and key before a signer can run.
// For a new ordinary generation it returns the DN index to insert atomically
// with the verified CSR or imported path. Existing and continuity generations
// keep their current DN authority.
func (s *Store) reserveGeneration(tx transaction, id uuid.UUID, keyRef Digest, spki []byte, key identity.PublicKey, dn identity.DistinguishedName, from uuid.UUID) ([]byte, error) {
	var name []byte
	idx := s.config.index
	g := generation{Key: key.Canonical(), Name: dn.Canonical(), KeyRef: keyRef}
	if err := immutableBytes(tx, idx("keyref", keyRef[:]), id[:]); err != nil {
		return nil, err
	}
	entry := idx("generation", id[:])
	old, err := read[generation](tx, entry)
	switch err {
	case ErrMissing:
		if _, err := read[uuid.UUID](tx, idx("primary")); err == ErrMissing {
			if sha256.Sum256(spki) != s.config.PublicKey || keyRef != s.config.Site.KeyPlan {
				return nil, ErrConflict
			}
			if err := insert(tx, idx("primary"), id); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		}
		if err := s.initObligations(tx, id); err != nil {
			return nil, err
		}
		if err := insert(tx, entry, g); err != nil {
			return nil, err
		}
		if from != uuid.Nil {
			// A guided CSR reserves only the fresh key. The name stays with the
			// predecessor until the ordinary continuity transfer is committed.
			plan, e := s.guidedPlan(tx, id)
			if e != nil || plan.Reference.Version != 0 || from == id {
				return nil, ErrConflict
			}
			revision, q, e := s.active(tx)
			if e != nil || revision != plan.Request.Base || q.issuer(from).Path.Generation != from || s.checkDNAuthority(tx, from) != nil {
				return nil, ErrConflict
			}
			source, e := read[generation](tx, idx("generation", from[:]))
			if e != nil || !bytes.Equal(source.Name, g.Name) {
				return nil, ErrConflict
			}
		} else {
			dnID := dn.Digest()
			name = idx("name", dnID[:])
		}
		for _, part := range append(key.Components(), key) {
			hash := part.Digest()
			if err := insert(tx, idx("issuer-key", hash[:]), id); err != nil {
				return nil, err
			}
		}
	case nil:
		if from != uuid.Nil {
			return nil, ErrConflict
		}
		if err := s.checkDNAuthority(tx, id); err != nil {
			return nil, err
		}
		if !bytes.Equal(old.Key, g.Key) || !bytes.Equal(old.Name, g.Name) || old.KeyRef != keyRef {
			return nil, ErrConflict
		}
	default:
		return nil, err
	}

	return name, nil
}
