// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// PrepareCSR reserves the identity before signing. Replay returns the
// persisted request without reopening the signer or generating a new key.
func PrepareCSR(store *registry.Store, e registry.Enrollment, source Source) ([]byte, error) {
	return prepareCSR(nil, store, e, source)
}

// PrepareLiveCSR uses the live registry's provider admission before opening
// or signing. It shares the durable enrollment owner with offline PrepareCSR;
// no transaction remains open while awaiting or using the provider.
func PrepareLiveCSR(ctx context.Context, store *registry.Store, e registry.Enrollment, source Source) ([]byte, error) {
	if ctx == nil {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return prepareCSR(ctx, store, e, source)
}

func prepareCSR(ctx context.Context, store *registry.Store, e registry.Enrollment, source Source) ([]byte, error) {
	if store == nil || !source.valid() || source.Reference() != e.KeyRef || !source.matchesIdentity(e.SPKI) {
		return nil, ErrSource
	}
	var signingErr error
	der, err := store.EnrollCSR(e, func() ([]byte, error) {
		var csr []byte
		create := func() error {
			racut.Mark("csr-signing")
			csr, signingErr = source.CreateCSR(e.SubjectDER, e.SPKI)
			racut.Mark("csr-signed")
			return signingErr
		}
		if ctx != nil {
			provider := source.Reference()
			if source.mode == token {
				provider = source.instance
			}
			signingErr = store.WithProvider(ctx, provider, create)
		} else {
			signingErr = create()
		}
		return csr, signingErr
	})
	// Preserve the safe provider classification, particularly uncertain signer
	// retirement, without losing the registry's durable uncertainty verdict.
	if signingErr == nil {
		return der, err
	}
	return der, errors.Join(err, signingErr)
}

// Handle owns a single signer until Close or transfer to NewCatalog. Its
// private state is shared by copies, so closing a copy invalidates all copies.
type Handle struct {
	owner *pending
}

type pending struct {
	mu     sync.Mutex
	signer *bound
}

type bound struct {
	store         *registry.Store
	path          registry.Path
	keys          []identity.PublicKey
	key           signingKey
	keyRef        registry.Digest
	provider      registry.Digest
	portableToken bool
	class         registry.EffectClass
	profile       decision.Algorithm
}

// Open rechecks the archived path and the local parent observation, then
// binds the signing key to the exact issuing certificate. A stale mandatory
// observation prepares only a revocation-capable candidate. Opening neither
// activates the generation nor authorizes signing. Shared PKCS#11 devices
// require the site's guard before opening so an existing operation cannot
// overlap possession checks on the same provider.
func Open(store *registry.Store, path registry.Path, source Source, at time.Time) (*Handle, error) {
	if store == nil || at.IsZero() {
		return nil, ErrPath
	}
	chain, err := store.LoadPath(path)
	if err != nil || len(chain.DER) == 0 || composite.CheckTransportChain(chain.DER) != nil {
		return nil, ErrPath
	}
	if chain.KeyRef != source.Reference() {
		return nil, ErrSource
	}
	b := &bound{
		store:    store,
		path:     path,
		keyRef:   chain.KeyRef,
		provider: chain.KeyRef,
		class:    registry.SoftwareEffect,
		profile:  source.Algorithm(),
	}
	// Token references can share a single non-reentrant device. Local and
	// software handles each own their independent key material.
	if source.mode == token {
		b.provider = source.instance
		b.portableToken = source.binding != nil
		b.class = registry.ProviderEffect
	}
	var issuer *x509.Certificate
	for _, der := range chain.DER {
		issuer, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrPath
		}
		pub, err := identity.ParseSPKI(issuer.RawSubjectPublicKeyInfo)
		if err != nil {
			return nil, ErrPath
		}
		if !separate(pub, b.keys) {
			return nil, ErrConflict
		}
		b.keys = append(b.keys, pub)
	}
	const required = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&required != required {
		return nil, ErrPath
	}
	if _, err = b.ready(at); err != nil {
		return nil, err
	}
	var challenge [32]byte
	if _, err = rand.Read(challenge[:]); err != nil {
		return nil, ErrProof
	}
	bind := func() error {
		key, err := source.bind(issuer.RawSubjectPublicKeyInfo, challenge[:], path.Version)
		if err == nil {
			b.key = key
		}
		return err
	}
	if source.mode == token {
		err = store.WithProvider(context.Background(), b.provider, bind)
	} else {
		err = bind()
	}
	if err != nil {
		return nil, err
	}
	return &Handle{owner: &pending{signer: b}}, nil
}

func (b *bound) ready(at time.Time) (bool, error) {
	if err := b.store.CheckSignerAccess(b.path); err != nil {
		return false, ErrPath
	}
	leaf, err := b.store.CheckParent(b.path, at)
	if err != nil {
		return false, ErrPath
	}
	for _, key := range b.keys {
		status, err := b.store.KeyStatus(key)
		if err != nil || status.Blocked {
			return false, ErrConflict
		}
	}
	return leaf, nil
}

func (h *Handle) take() *bound {
	if h == nil || h.owner == nil {
		return nil
	}
	h.owner.mu.Lock()
	defer h.owner.mu.Unlock()
	b := h.owner.signer
	h.owner.signer = nil
	return b
}

// Close releases an unclaimed signer. It is harmless after transfer.
func (h *Handle) Close() error {
	if b := h.take(); b != nil {
		return b.key.close()
	}
	return nil
}

func separate(a identity.PublicKey, others []identity.PublicKey) bool {
	if a.AlgorithmOID() == "" {
		return false
	}
	for _, b := range others {
		if conflict, err := a.SharesMaterial(b); err != nil || conflict {
			return false
		}
	}
	return true
}

// Catalog is a prepared set for one registry. Each generation has an
// independent lifecycle. Copying the catalog does not copy ownership.
type Catalog struct {
	entries    map[uuid.UUID]*entry
	membership *membership
}

// This lock protects the lifetime of a candidate during an activation.
// Never hold a signer mutex while waiting for a provider claim.
type membership struct {
	sync.RWMutex
	store     *registry.Store
	roles     []identity.PublicKey
	closed    bool
	resources io.Closer
	closeErr  error
}

// SharesOwner reports whether two catalogs share handle lifetimes. A copy
// by value is still the same owner, including after closure. Two zero-value
// catalogs have no owner and cannot be activated.
func (c *Catalog) SharesOwner(other *Catalog) bool {
	return c != nil && other != nil && c.membership != nil && c.membership == other.membership
}

type entry struct {
	mu       sync.Mutex
	signer   *bound
	closeErr error
}

// NewCatalog consumes all supplied handles, even on failure. limit is the
// configured capacity for generations and other role keys combined.
// otherRoles is the complete inventory of service and enrollment keys,
// including reserved and retired roles. A nil inventory is unknown. An
// explicitly empty inventory is permitted for a standalone offline setup.
func NewCatalog(handles []*Handle, otherRoles []identity.PublicKey, limit int) (*Catalog, error) {
	return newCatalog(nil, handles, otherRoles, limit)
}

// NewRetiredCatalog checks and retains the public role inventory when the
// candidate withdraws its final signer. A zero-value Catalog cannot prove
// that these checks took place.
func NewRetiredCatalog(store *registry.Store, otherRoles []identity.PublicKey) (*Catalog, error) {
	if store == nil {
		return nil, ErrConflict
	}
	return newCatalog(store, nil, otherRoles, registry.MaxPlanBindings)
}

func newCatalog(store *registry.Store, handles []*Handle, otherRoles []identity.PublicKey, limit int) (*Catalog, error) {
	c := &Catalog{
		entries:    make(map[uuid.UUID]*entry),
		membership: &membership{},
	}
	reject := func(reason error) (*Catalog, error) {
		for _, h := range handles {
			if h.Close() != nil {
				reason = errors.Join(reason, ErrClose)
			}
		}
		return nil, errors.Join(reason, c.Close())
	}
	if store == nil && len(handles) == 0 || otherRoles == nil || limit < len(handles) || len(otherRoles) > limit-len(handles) {
		return reject(ErrConflict)
	}
	for i, key := range otherRoles {
		if !separate(key, otherRoles[:i]) {
			return reject(ErrConflict)
		}
	}
	for _, h := range handles {
		b := h.take()
		if b == nil {
			return reject(ErrClosed)
		}
		id := b.path.Generation
		if c.entries[id] != nil || store != nil && store != b.store {
			return reject(errors.Join(ErrConflict, b.key.close()))
		}
		store = b.store
		if !c.accepts(b, otherRoles) {
			return reject(errors.Join(ErrConflict, b.key.close()))
		}
		c.entries[id] = &entry{signer: b}
	}
	for _, key := range otherRoles {
		if store.CheckNonCAKey(key) != nil {
			return reject(ErrConflict)
		}
	}
	c.membership.store = store
	c.membership.roles = slices.Clone(otherRoles)
	return c, nil
}

// Shared public ancestors are permitted. An online signer cannot be the
// parent of another managed signer or overlap an independently managed key.
func (c *Catalog) accepts(b *bound, others []identity.PublicKey) bool {
	for _, key := range b.keys {
		if !separate(key, others) {
			return false
		}
	}
	for _, e := range c.entries {
		prior := e.signer.keys
		if !separate(b.keys[len(b.keys)-1], prior) || !separate(prior[len(prior)-1], b.keys) {
			return false
		}
	}
	return true
}

// Ready revalidates a generation and its local parent status. A false
// result without error suspends leaf issuance only. This observation is not
// a lease or a grant. Recheck all affected facts at effect commitment.
func (c *Catalog) Ready(id uuid.UUID, at time.Time) (registry.Path, bool, error) {
	if c == nil || c.entries == nil {
		return registry.Path{}, false, ErrClosed
	}
	e := c.entries[id]
	if e == nil {
		return registry.Path{}, false, ErrClosed
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.signer == nil {
		return registry.Path{}, false, ErrClosed
	}
	leaf, err := e.signer.ready(at)
	if err != nil {
		return registry.Path{}, false, err
	}
	return e.signer.path, leaf, nil
}

func (e *entry) close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.signer == nil {
		return e.closeErr
	}
	b := e.signer
	e.signer = nil
	e.closeErr = b.key.close()
	return e.closeErr
}

// Retire waits for the selected handle, then closes it. This only releases
// resources. It never changes durable lifecycle or publication obligations.
func (c *Catalog) Retire(id uuid.UUID) error {
	if c == nil || c.entries == nil {
		return ErrClosed
	}
	e := c.entries[id]
	if e == nil {
		return ErrClosed
	}
	c.membership.Lock()
	defer c.membership.Unlock()
	return e.close()
}

// Close drops all signing capabilities, then releases attached provider
// leases. It does not close the registry or managers owned by another catalog.
// Every call waits for each handle to be released and retains a close failure.
func (c *Catalog) Close() error {
	if c == nil || c.entries == nil {
		return nil
	}
	c.membership.Lock()
	defer c.membership.Unlock()
	if c.membership.closed {
		return c.membership.closeErr
	}
	c.membership.closed = true
	var result error
	for _, e := range c.entries {
		if e.close() != nil {
			result = ErrClose
		}
	}
	if result == nil && c.membership.resources != nil {
		if err := c.membership.resources.Close(); err != nil {
			result = errors.Join(ErrClose, err)
		}
	}
	c.membership.closeErr = result
	return result
}
