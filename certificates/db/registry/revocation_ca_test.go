// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

func TestCARevocationBoundary(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		key := incidentKey(t, e.cert.RawSubjectPublicKeyInfo)
		before, err := s.CAKeyStatus(key)
		must(t, err)
		request := RevocationRequest{
			CAKey:     &CAKeyRevocation{ID: uuid.New(), SPKI: key.RawDER(), Key: before.Key, Version: before.Version},
			Authority: before.Authority, Epoch: before.Epoch, Revision: before.Revision,
			Reason: 2, At: clock(), Actor: digest("local operator"), Proof: digest("local revocation mandate"),
		}
		for _, change := range []func(*RevocationRequest){
			func(r *RevocationRequest) { r.Reason = 1 },
			func(r *RevocationRequest) { r.Issuance = uuid.New() },
			func(r *RevocationRequest) { r.Authority = uuid.New() },
			func(r *RevocationRequest) { r.Component = digest("foreign component") },
			func(r *RevocationRequest) { r.At = r.At.Add(time.Nanosecond) },
			func(r *RevocationRequest) { r.Actor = Digest{} },
			func(r *RevocationRequest) { r.At = r.At.In(time.FixedZone("offset", 3600)) },
		} {
			bad := request
			change(&bad)
			if err := s.RecordRevocation(bad); err == nil {
				t.Fatal("invalid local target accepted")
			}
			current, err := s.CAKeyStatus(key)
			must(t, err)
			if current != before {
				t.Fatal("refusal changed key state")
			}
		}
		ref := crlRegister(t, s, e, crlFirstURL)
		leafRequest, _ := crlIssue(t, s, e, ref, 89)
		// All ordinary certificate fields are valid. Only the extra local CA
		// target makes this request inadmissible to the protocol guard.
		if !leafRequest.valid() {
			t.Fatal("invalid positive control")
		}
		mixed := leafRequest
		mixed.CAKey = request.CAKey
		g := guardOpen(t, s)
		if _, err := g.Revoke(t.Context(), s, RevocationAuthorization{
			Request: request, Facts: decision.Request{Intent: decision.Revoke, Authorized: true},
		}); err != ErrInvalid {
			t.Fatal("protocol adapter acquired local CA power", err)
		}
		if _, err := g.Revoke(t.Context(), s, crlRevokeGrant(t, s, mixed)); err != ErrInvalid {
			t.Fatal("protocol guard accepted mixed certificate and local CA targets", err)
		}
		if _, err := s.Revocation(leafRequest.Issuance); err != ErrMissing {
			t.Fatal("refused mixed target created a revocation", err)
		}
		if current, err := s.CAKeyStatus(key); err != nil || current != before {
			t.Fatal("refused mixed target changed the CA key", err)
		}
		must(t, s.RecordRevocation(request))
		must(t, s.Close())
		s = f.open(t)
		record, err := s.Compromise(CompromiseRef{Source: LocalCACompromise, ID: request.CAKey.ID})
		must(t, err)
		if record.Declaration.Key != key.Digest() {
			t.Fatal("wrong durable block")
		}
		after, err := s.CAKeyStatus(key)
		must(t, err)
		if !after.Blocked {
			t.Fatal("block lost after restart")
		}
		if _, err := s.Revocation(request.CAKey.ID); err != ErrMissing {
			t.Fatal("fabricated parent revocation", err)
		}
		if err := s.RecordRevocation(request); err != ErrConflict {
			t.Fatal("local operation replay accepted", err)
		}
		if _, err := s.LoadPath(e.path); err != nil {
			t.Fatal("historical path lost", err)
		}
	})
}
