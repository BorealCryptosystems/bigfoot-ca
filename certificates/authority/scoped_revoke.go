// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/acmerevoke"
	"github.com/google/uuid"
)

// ErrRevocationCredential indicates that no verified identity is available.
var ErrRevocationCredential = errors.New("revocation credential required")

// ErrRevocationDenied is returned only for an authenticated, owned object.
var ErrRevocationDenied = errors.New("revocation permission denied")

// RevocationGrant is a trusted, exact historical policy. The provisioner
// identifier is its stable ID. The issuer's current issuance permissions
// do not confer a revocation right. Self and Token are separate permissions.
type RevocationGrant struct {
	Policy decision.Policy
	Self   bool
	Token  bool
}

type revocationKey struct {
	generation  uuid.UUID
	provisioner registry.Digest
	protocol    decision.Protocol
	profile     decision.Profile
	population  string
}

func (x *ScopedLists) addGrant(grant RevocationGrant) error {
	s := grant.Policy.Scope
	k := revocationKey{s.Generation, sha256.Sum256([]byte(s.Provisioner)), s.Protocol, s.Subject, s.Population}
	if !grant.Self && !grant.Token || s.Protocol != decision.Native && s.Protocol != decision.ACME ||
		len(s.Provisioner) == 0 || len(s.Provisioner) > registry.MaxProvisionerBytes || s.Population == "" ||
		len(s.Population) > registry.MaxProvisionerBytes || s.Subject.Algorithm.Name == "" || s.Generation == uuid.Nil {
		return registry.ErrInvalid
	}
	if _, ok := x.grants[k]; ok {
		return registry.ErrConflict
	}
	grant.Policy = copyListPolicy(grant.Policy)
	x.grants[k] = grant
	return nil
}

// RevocationResult distinguishes durable recording from verified coverage.
// A pending publication is resumed separately, never by replaying the POST.
type RevocationResult struct {
	Issuance  uuid.UUID
	Recorded  bool
	Published bool
}

func (x *ScopedLists) resolve(id uuid.UUID, serial string) (registry.Reservation, error) {
	if id == uuid.Nil {
		return x.store.Resolve(serial, uuid.Nil)
	}
	v, err := x.store.Issuance(id)
	if err != nil {
		return registry.Reservation{}, err
	}
	return v, nil
}

// RevokeScoped authenticates the operation at the same boundary as its
// object. For a bearer mandate the signed subject must select this issuance
// UUID or an independently unambiguous serial. A verified TLS peer can only
// revoke its own exact leaf. The caller supplies the verified TLS chain.
func (a *Authority) RevokeScoped(ctx context.Context, id uuid.UUID, o *RevokeOptions) (RevocationResult, error) {
	return a.revokeScoped(ctx, id, o, nil, nil)
}

// holder is populated only by a verified application proof. It is not a
// synthetic TLS peer. Both holder transports require the historical Self right.
func (a *Authority) revokeScoped(ctx context.Context, id uuid.UUID, o *RevokeOptions, holder []byte, consume func() error) (RevocationResult, error) {
	var out RevocationResult
	x := a.ScopedLists()
	proof := len(holder) != 0
	var acmeEvidence acmerevoke.Evidence
	verifiedACME := false
	if o != nil && o.ACME && o.Crt != nil {
		acmeEvidence, verifiedACME = acmerevoke.Lookup(ctx, o.Crt.Raw)
	}
	if x == nil || a.mtcRole || o == nil || !o.PassiveOnly || o.ReasonCode < 0 || o.ReasonCode > 10 ||
		o.ReasonCode == 7 || o.ReasonCode == 8 || id == uuid.Nil && o.Serial == "" || o.ACME && !verifiedACME ||
		verifiedACME && (o.MTLS || o.OTT != "" || proof || consume != nil) ||
		proof && (o.MTLS || o.OTT != "" || consume == nil) || !verifiedACME && !proof && o.MTLS == (o.OTT != "") {
		return out, registry.ErrInvalid
	}
	self := o.MTLS || proof || verifiedACME && acmeEvidence.Proof == acmerevoke.CertificateKeyProof
	var provisionerID, subject string
	var tokenPrincipal registry.Digest
	if o.MTLS {
		if o.Crt == nil || len(o.VerifiedChains) == 0 || len(o.VerifiedChains[0]) == 0 || o.VerifiedChains[0][0] == nil ||
			!bytes.Equal(o.VerifiedChains[0][0].Raw, o.Crt.Raw) {
			return out, ErrRevocationCredential
		}
	} else if verifiedACME {
		provisionerID = acmeEvidence.Provisioner
	} else if !proof {
		if provisioner.MethodFromContext(ctx) != provisioner.RevokeMethod {
			return out, ErrRevocationCredential
		}
		p, err := a.authorizeToken(ctx, o.OTT)
		if err != nil || p == nil || p.AuthorizeRevoke(ctx, o.OTT) != nil {
			return out, ErrRevocationCredential
		}
		_, claims, err := a.getProvisionerFromToken(o.OTT)
		if err != nil || claims == nil {
			return out, ErrRevocationCredential
		}
		provisionerID, subject = p.GetID(), claims.Subject
		if p.GetType() == provisioner.TypeOIDC || p.GetType() == provisioner.TypeK8sSA {
			// Fixed-identity credentials cannot put a certificate serial in sub.
			// Keep the provisioner's own revoke checks and bind the verified identity
			// to the immutable issuing principal instead of trusting a requested target.
			tokenPrincipal, err = authenticatedJWTPrincipal(p, o.OTT)
			if err != nil {
				return out, ErrRevocationCredential
			}
		}

	}
	if verifiedACME {
		stored, err := x.store.ByLeaf(o.Crt.Raw)
		if err != nil {
			return out, err
		}
		if id != uuid.Nil && id != stored.ID {
			return out, registry.ErrMissing
		}
		id = stored.ID
	}
	v, err := x.resolve(id, o.Serial)
	if err != nil {
		return out, err
	}
	r := v.Request
	if verifiedACME && (r.Protocol != registry.ACME || r.Provisioner != sha256.Sum256([]byte(acmeEvidence.Provisioner))) {
		return out, registry.ErrMissing
	}
	var actor registry.Digest
	if !self {
		if sha256.Sum256([]byte(provisionerID)) != r.Provisioner {
			return out, registry.ErrMissing
		}
		if tokenPrincipal != (registry.Digest{}) {
			if r.Protocol != registry.Native || r.Principal != tokenPrincipal {
				return out, registry.ErrMissing
			}
		} else if !verifiedACME && subject != v.ID.String() {
			if subject != r.Serial {
				return out, registry.ErrMissing
			}
			bySerial, err := x.store.Resolve(r.Serial, uuid.Nil)
			if err != nil {
				return out, err
			}
			if bySerial.ID != v.ID {
				return out, registry.ErrMissing
			}
		}
		actor = r.Provisioner
		if tokenPrincipal != (registry.Digest{}) {
			actor = tokenPrincipal
		}
		if verifiedACME {
			actor = acmeEvidence.Account
		}
	}
	leaf, err := x.store.Receipt(v.ID)
	if err != nil {
		return out, err
	}
	if self {
		if o.MTLS || verifiedACME {
			holder = o.Crt.Raw
		}
		if !bytes.Equal(holder, leaf.Leaf) {
			return out, registry.ErrMissing
		}
		actor = leaf.Fingerprint
	}
	if o.Serial != "" && r.Serial != o.Serial {
		return out, registry.ErrConflict
	}
	var protocol decision.Protocol
	switch r.Protocol {
	case registry.Native:
		protocol = decision.Native
	case registry.ACME:
		protocol = decision.ACME
	default:
		return out, ErrRevocationDenied
	}
	profile, err := x.store.IssuedProfile(v.ID)
	if err != nil {
		return out, err
	}
	grant, ok := x.grants[revocationKey{r.Path.Generation, r.Provisioner, protocol, profile, r.Assignment.EffectivePopulation()}]
	if !ok || self && !grant.Self || !self && !grant.Token {
		return out, ErrRevocationDenied
	}
	if _, ok := x.rules[r.Publication]; !ok {
		return out, registry.ErrConflict
	}
	rev, err := x.revision()
	if err != nil {
		return out, err
	}
	state, err := x.store.IssuerState(r.Path.Generation)
	if err != nil {
		return out, err
	}
	// Only public, fixed-size facts are retained, never the token or its hash.
	h := sha256.New()
	h.Write([]byte("scoped-revocation/v1"))
	h.Write(actor[:])
	h.Write(v.ID[:])
	h.Write(leaf.Fingerprint[:])
	h.Write([]byte{byte(o.ReasonCode)})
	request := registry.RevocationRequest{Authority: x.store.AuthorityID(), Epoch: x.store.Epoch(), Revision: rev.Number,
		Issuance: v.ID, Reason: o.ReasonCode, At: time.Now().UTC().Truncate(time.Second), Actor: actor, Proof: registry.Digest(h.Sum(nil))}
	auth := registry.RevocationAuthorization{Request: request, Policy: copyListPolicy(grant.Policy),
		Facts: decision.Request{Scope: grant.Policy.Scope, Intent: decision.Revoke, Proof: decision.AuthorizedRevocation, Authorized: true, State: state}}
	auth.Facts.Now = request.At
	if !decision.Evaluate(auth.Facts, auth.Policy).Allowed() {
		return out, ErrRevocationDenied
	}
	if consume != nil {
		if err := consume(); err != nil {
			return out, errors.Join(ErrRevocationCredential, err)
		}
	}
	d, err := x.guard.Revoke(ctx, x.store, auth)
	if err != nil {
		return out, err
	}
	out.Issuance = v.ID
	out.Recorded = true
	if a.config != nil && a.config.CRL != nil && a.config.CRL.GenerateOnRevoke {
		if err := x.Publish(ctx, d.Scope); err != nil {
			return out, errors.Join(registry.ErrUncertain, err)
		}
	}
	status, err := x.store.CRLStatus(d.Scope)
	if err != nil {
		return out, err
	}
	out.Published = status.Published.Covered >= d.Sequence && x.store.CheckPublicationEvidence(d.Scope) == nil
	return out, nil
}

// IsCertificateRevoked reads the durable recording state of an exact leaf.
// It does not establish that a CRL has been published. Callers must authorize
// access before exposing this result; the method grants no revocation right.
// Authorities without an issuer registry retain the legacy serial lookup.
func (a *Authority) IsCertificateRevoked(ctx context.Context, leaf *x509.Certificate) (bool, error) {
	if ctx == nil || leaf == nil || len(leaf.Raw) == 0 || leaf.SerialNumber == nil {
		return false, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	lists := a.ScopedLists()
	if lists == nil {
		return a.IsRevoked(leaf.SerialNumber.String())
	}
	stored, err := lists.store.ByLeaf(leaf.Raw)
	if errors.Is(err, registry.ErrMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = lists.store.Revocation(stored.ID)
	if errors.Is(err, registry.ErrMissing) {
		return false, nil
	}
	return err == nil, err
}
