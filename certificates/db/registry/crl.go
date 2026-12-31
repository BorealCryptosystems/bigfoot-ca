// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"golang.org/x/net/idna"
)

// CRLScope identifies a single complete, direct list. Owner is the archived
// signing path, IDP the exact issuing distribution point URI. Aliases are
// up to 15 sorted historical publication URLs, not a partitioning mechanism.
// URLs are canonical HTTP(S) locations of at most 2048 bytes, with absolute
// paths and no credentials, escapes, query, fragment or explicit default port.
// This registry does not fetch URLs or authorize a signer.
type CRLScope struct {
	Owner   Path
	IDP     string
	Aliases []string
}

// CRLPhase separates live operation, incomplete import and first publication.
// Recording revocations remains possible in every phase.
type CRLPhase string

const (
	CRLOpen         CRLPhase = "open"
	CRLSuspended    CRLPhase = "suspended"
	CRLRepublishing CRLPhase = "republishing"
)

// CRLCheckpoint is the per-scope part of a frozen inventory. Empty Reserved
// means no number consumed. Sequence covers all decisions, Published only
// the last confirmed readback. Numbers are canonical positive decimal strings.
type CRLCheckpoint struct {
	Scope     Digest
	Reserved  string
	Sequence  uint64
	Decisions Digest
	Published CRLProof
}

// CRLProof binds the confirmed bytes to their exact issuer and snapshot.
// The zero value means there has not been a confirmed publication.
type CRLProof struct {
	Number      string
	Fingerprint Digest
	Covered     uint64
	Owner       Path
	// The validity window is taken from the verified DER at confirmation.
	// Issuance can recheck it without reading every revoked serial.
	ThisUpdate    time.Time
	NextUpdate    time.Time
	Reservation   Digest
	Authorization Digest
}

// CRLStatus is an owned snapshot. Term fences earlier producers. A pending
// reservation without Staged is not permission to retry a signature.
type CRLStatus struct {
	CRLCheckpoint
	Change   uint64
	Policy   CRLScope
	Phase    CRLPhase
	Term     uint64
	Recovery uuid.UUID
	Pending  *CRLReservation
	Staged   Digest
}

// NextNumber returns the only reservable successor. Exhaustion cannot wrap.
func (h CRLCheckpoint) NextNumber() (string, error) {
	n := new(big.Int)
	if h.Reserved != "" {
		if !validSerial(h.Reserved) {
			return "", ErrInvalid
		}
		n.SetString(h.Reserved, 10)
	}
	next := n.Add(n, big.NewInt(1)).String()
	if !validSerial(next) {
		return "", ErrConflict
	}
	return next, nil
}

func crlLess(a, b string) bool {
	return len(a) < len(b) || len(a) == len(b) && a < b
}

// Keep a single spelling for each route. Only canonical HTTP(S)
// locations are admitted. Credentials, queries and fragments cannot be
// hidden in the scope or copied into its audit record.
// ValidDistributionPoint applies the same URL policy before enrollment and import.
func ValidDistributionPoint(raw string) bool { return crlURL(raw) }
func crlURL(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 || strings.ContainsAny(raw, "?#%\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil ||
		u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Hostname(), ".") || strings.HasSuffix(u.Host, ":") ||
		!strings.HasPrefix(u.Path, "/") || path.Clean(u.Path) != u.Path || u.String() != raw {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || port[0] == '0' || n == 443 && u.Scheme == "https" || n == 80 && u.Scheme == "http" {
			return false
		}
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return host == ip.String() && ip.Is6() == strings.HasPrefix(u.Host, "[") && !ip.Is4In6()
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil || host != ascii || len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
	}
	return true
}

func (p CRLScope) urls() []string {
	return append([]string{p.IDP}, p.Aliases...)
}

func (p CRLScope) reference(c Config) (Digest, error) {
	if !validID(p.Owner.Generation) || !present(p.Owner.Version) || !present(p.Owner.Chain) ||
		len(p.Aliases) > 15 || !slices.IsSorted(p.Aliases) {
		return Digest{}, ErrInvalid
	}
	fields := [][]byte{[]byte("crl-scope/v1"), c.Site.Authority[:], p.Owner.Generation[:]}
	urls := p.urls()
	for i, raw := range urls {
		if !crlURL(raw) || slices.Contains(urls[:i], raw) {
			return Digest{}, ErrInvalid
		}
		d := sha256.Sum256([]byte(raw))
		fields = append(fields, d[:])
	}
	return sha256.Sum256(encode(fields...)), nil
}

// RegisterCRLScope reserves a population and every route exactly once.
// A recertification does not create a new scope. The returned digest is
// Request.Publication. A new DN owner requires separate continuity proofs.
func (s *Store) RegisterCRLScope(p CRLScope) (Digest, error) {
	ref, err := p.reference(s.config)
	if err != nil {
		return Digest{}, err
	}
	err = s.run(true, func(tx transaction) error {
		if err := s.crlKey(tx, p.Owner); err != nil {
			return err
		}
		idx := s.config.index
		if err := insert(tx, idx("crl-owner", p.Owner.Generation[:]), ref); err != nil {
			return err
		}
		if err := s.bindObligationScope(tx, p.Owner.Generation, ref); err != nil {
			return err
		}
		for _, raw := range p.urls() {
			d := sha256.Sum256([]byte(raw))
			if err := insert(tx, idx("crl-url", d[:]), ref); err != nil {
				return err
			}
		}
		h := CRLStatus{
			CRLCheckpoint: CRLCheckpoint{Scope: ref},
			Policy:        p, Phase: CRLOpen, Term: 1,
		}
		// A converted site has no implicit zero watermark. Explicit offline
		// import of the verified bound precedes its first local publication.
		if s.importing {
			h.Phase = CRLSuspended
			h.Recovery = s.config.Site.Attempt
		}
		if err := requireAbsent(tx, idx("crl-head", ref[:])); err != nil {
			return err
		}
		return s.updateCRL(tx, h)
	})
	if err != nil {
		return Digest{}, err
	}
	return ref, nil
}

func (s *Store) crlKey(tx transaction, owner Path) error {
	if err := s.notRetired(tx, owner.Generation); err != nil {
		return err
	}
	if err := s.checkDNAuthority(tx, owner.Generation); err != nil {
		return err
	}
	chain, err := s.chain(tx, owner)
	if err != nil {
		return err
	}
	if err = s.checkRecordedRevocation(tx, owner); err != nil {
		return err
	}
	for i, der := range chain.DER {
		cert, err := x509.ParseCertificate(der)
		if err != nil || i == len(chain.DER)-1 && cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
			return ErrInvalid
		}
		key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return ErrStore
		}
		status, err := s.keyStatus(tx, key)
		if err != nil {
			return err
		}
		if status.Blocked {
			return ErrConflict
		}
	}
	return nil
}

func (s *Store) crlHead(tx transaction, ref Digest) (CRLStatus, error) {
	var zero CRLStatus
	if !present(ref) {
		return zero, ErrInvalid
	}
	raw, err := tx.get(s.config.index("crl-head", ref[:]))
	if err != nil {
		return zero, err
	}
	var h CRLStatus
	if canonical(raw, &h) != nil || !validCounter(h.Change) {
		return zero, ErrStore
	}
	// A partially restored pointer must not conceal a later receipt.
	// A complete rollback still requires the external frozen inventory.
	mark, err := read[Digest](tx, s.config.index("crl-change", ref[:], number(h.Change)))
	if err != nil || mark != sha256.Sum256(raw) ||
		requireAbsent(tx, s.config.index("crl-change", ref[:], number(h.Change+1))) != nil {
		return zero, ErrStore
	}
	origin, err := s.scopeOrigin(tx, h.Policy.Owner.Generation, ref)
	if err != nil {
		return zero, ErrStore
	}
	original := h.Policy
	original.Owner.Generation = origin
	derived, err := original.reference(s.config)
	if err != nil || h.Scope != ref || derived != ref || !validCounter(h.Term) ||
		h.Reserved != "" && !validSerial(h.Reserved) || h.Sequence != 0 && !validCounter(h.Sequence) ||
		(h.Sequence != 0) != present(h.Decisions) || (h.Phase != CRLOpen) != validID(h.Recovery) ||
		h.Phase != CRLOpen && h.Phase != CRLSuspended && h.Phase != CRLRepublishing {
		return zero, ErrStore
	}
	binding, err := read[Digest](tx, s.config.index("crl-owner", h.Policy.Owner.Generation[:]))
	if err != nil || binding != ref {
		return zero, ErrStore
	}
	pub := h.Published
	if pub != (CRLProof{}) && (!validSerial(pub.Number) || !present(pub.Fingerprint) ||
		!present(pub.Reservation) || pub.ThisUpdate.IsZero() || !pub.ThisUpdate.Before(pub.NextUpdate) || pub.Owner.Generation != h.Policy.Owner.Generation || pub.Covered > h.Sequence || crlLess(h.Reserved, pub.Number)) {
		return zero, ErrStore
	}
	if h.Pending != nil {
		r := h.Pending
		if r.Scope != ref || r.Owner != h.Policy.Owner || r.Number != h.Reserved || !validSerial(r.Number) ||
			r.Term != h.Term || r.Sequence > h.Sequence || !crlLess(pub.Number, r.Number) || h.Phase == CRLSuspended {
			return zero, ErrStore
		}
		stored, err := read[CRLReservation](tx, s.config.index("crl-reservation", ref[:], []byte(r.Number)))
		if err != nil || stored != *r {
			return zero, ErrStore
		}
	} else if present(h.Staged) {
		return zero, ErrStore
	}
	return h, nil
}

func (s *Store) updateCRL(tx transaction, h CRLStatus) error {
	h.Change++
	if !validCounter(h.Change) {
		return ErrConflict
	}
	raw, err := json.Marshal(h)
	if err != nil || len(raw) > maxRecord {
		return ErrInvalid
	}
	if err = insert(tx, s.config.index("crl-change", h.Scope[:], number(h.Change)), sha256.Sum256(raw)); err != nil {
		return err
	}
	if tx.set(s.config.index("crl-head", h.Scope[:]), raw) != nil {
		return ErrStore
	}
	return nil
}

// Generations without local CRL publication may keep an opaque reference,
// but cannot borrow an existing local scope. Once a generation is bound,
// all its future reservations must target its own immutable publication.
func (s *Store) checkPublication(tx transaction, r Request, historical bool) error {
	ref, err := read[Digest](tx, s.config.index("crl-owner", r.Path.Generation[:]))
	if err == ErrMissing {
		return requireAbsent(tx, s.config.index("crl-head", r.Publication[:]))
	}
	if err != nil {
		return err
	}
	if ref != r.Publication {
		return ErrConflict
	}
	h, err := s.crlHead(tx, ref)
	if err != nil || !s.scopeMember(tx, h, r.Path.Generation) {
		return ErrStore
	}
	if historical {
		return nil
	}
	if h.Phase != CRLOpen || h.Policy.Owner != r.Path {
		return ErrConflict
	}
	g := s.effects.Load()
	if g == nil {
		if err := requireAbsent(tx, s.config.index("effect-domains")); err != nil {
			return err
		}
		// The offline bootstrap predates guarded publications. Its first
		// reserved number has no service-level producer or operator mandate.
		if h.Published.Number == "" {
			return nil
		}
	}
	if h.Published.Number == "" {
		// Bootstrap without a published list is distinct from a lost
		// initial attempt or a subsequent lapse of freshness.
		if h.Pending != nil {
			return ErrConflict
		}
		return nil
	}
	now := s.now().UTC()
	pub := h.Published
	if now.Before(pub.ThisUpdate) || !now.Before(pub.NextUpdate) {
		return ErrConflict
	}
	proof, err := read[CRLProof](tx, s.config.index("crl-proof", ref[:], []byte(pub.Number)))
	if err != nil || proof != pub {
		return ErrStore
	}
	if present(pub.Authorization) {
		hash, err := read[Digest](tx, s.config.index("crl-authorization", ref[:], []byte(pub.Number)))
		if err != nil || hash != pub.Authorization {
			return ErrStore
		}
	}
	if h.Pending != nil && !present(h.Staged) && (g == nil || !g.producing(s, *h.Pending)) {
		return ErrConflict
	}
	return nil
}

// CRLStatus returns persistent state, including expired historical proof.
// Use PublishedCRL for current bytes after a successful readback.
func (s *Store) CRLStatus(ref Digest) (CRLStatus, error) {
	var h CRLStatus
	err := s.run(false, func(tx transaction) error {
		var err error
		h, err = s.crlHead(tx, ref)
		return err
	})
	if err != nil {
		return CRLStatus{}, err
	}
	return h, nil
}

// CRLForURL resolves a registered historical route exactly. Unknown routes
// never fall back to the current issuer's list.
func (s *Store) CRLForURL(raw string) (Digest, error) {
	if !crlURL(raw) {
		return Digest{}, ErrInvalid
	}
	d := sha256.Sum256([]byte(raw))
	var ref Digest
	err := s.run(false, func(tx transaction) error {
		var err error
		ref, err = read[Digest](tx, s.config.index("crl-url", d[:]))
		if err != nil {
			return err
		}
		h, err := s.crlHead(tx, ref)
		if err != nil || !slices.Contains(h.Policy.urls(), raw) {
			return ErrStore
		}
		return nil
	})
	if err != nil {
		return Digest{}, err
	}
	return ref, nil
}

// RefreshCRLPath accepts a recertified path of the same generation after
// external approval. It preserves the counter, decisions and former proofs.
func (s *Store) RefreshCRLPath(ref Digest, expected, next Path) error {
	if expected.Generation != next.Generation || expected == next || s.importing {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		if err := s.unguardedCRL(tx); err != nil {
			return err
		}
		h, err := s.crlHead(tx, ref)
		if err != nil {
			return err
		}
		if h.Pending != nil || h.Phase != CRLOpen || h.Policy.Owner != expected || !validCounter(h.Term+1) {
			return ErrConflict
		}
		if err = s.crlKey(tx, next); err != nil {
			return err
		}
		h.Term++
		h.Policy.Owner = next
		return s.updateCRL(tx, h)
	})
}
