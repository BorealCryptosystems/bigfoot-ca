// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

func continuityLeafPlan(t *testing.T, e issuer, serial uint64, point string) (Request, []byte) {
	t.Helper()
	r, _ := plan(t, e, serial, "continuity"+strconv.FormatUint(serial, 10))
	alg, err := asn1.Marshal(algorithm())
	must(t, err)
	template := &x509.Certificate{
		Subject:        pkix.Name{CommonName: "probe.example"},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		AuthorityKeyId: e.cert.SubjectKeyId,
		NotBefore:      clock().Add(-time.Minute), NotAfter: clock().Add(30 * time.Minute),
		CRLDistributionPoints: []string{point},
	}
	tbs, err := composite.MarshalUnsignedX509Template(template, e.cert.RawSubject, r.SPKI, alg, serial, derLimits())
	must(t, err)
	r.TBSHash = sha256.Sum256(tbs)
	return r, tbs
}

type continuityCase struct {
	source  issuer
	target  issuer
	parent  issuer
	issued  uuid.UUID
	oldLeaf []byte
	oldList []byte
	req     ContinuityRequest
	proof   ContinuityProof
}

func continuityFixture(t *testing.T, s *Store, f fixture, partition bool) (ContinuityRequest, ContinuityProof) {
	t.Helper()
	data := newContinuityCase(t, s, f, partition)
	return data.req, data.proof
}

func newContinuityCase(t *testing.T, s *Store, f fixture, partition bool) continuityCase {
	t.Helper()
	parent := ca(t, "Continuity root", newKey(t), nil, 1)
	source := ca(t, "Issuing CA", f.key, &parent, 2)
	target := ca(t, " issuing  ca ", newKey(t), &parent, 3)
	pin := sha256.Sum256(parent.cert.Raw)
	must(t, s.PinAnchor(parent.cert.Raw, pin, clock()))
	path, err := s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{source.cert.Raw}, clock())
	must(t, err)
	source.path = path
	parentList := parentCRL(t, parent, 1, clock())
	must(t, s.RecordParent(path, parentList, clock(), 0))
	ref := crlRegister(t, s, source, crlFirstURL, crlAlias)
	req := ContinuityRequest{
		Authority: f.c.Site.Authority, Epoch: f.c.Epoch, Revision: f.c.Revision,
		Source: path, SourceScope: ref, Target: uuid.New(), KeyRef: digest("isolated successor"),
		Anchor: pin, Intermediates: [][]byte{target.cert.Raw}, MaxUses: 32,
		Mode: ContinuousList, IDP: crlFirstURL, Aliases: []string{crlAlias},
		Clients: []Digest{digest("mixed path verifier")},
	}
	if partition {
		req.Mode = PartitionedLists
		req.IDP = crlNextURL
		req.Aliases = nil
	}
	r, tbs := continuityLeafPlan(t, source, 15, crlFirstURL)
	r.Publication = ref
	id, err := s.Reserve(r)
	must(t, err)
	oldLeaf := sign(t, source, tbs)
	must(t, s.Complete(id, oldLeaf, clock()))
	must(t, s.RecordRevocation(RevocationRequest{
		Authority: req.Authority, Revision: req.Revision, Epoch: req.Epoch, Issuance: id,
		At: clock(), Reason: 3, Actor: digest("owner"), Proof: digest("revocation authority"),
	}))
	reserved, body := crlPrepare(t, s, source, ref)
	must(t, s.ReserveCRL(reserved))
	oldList := sign(t, source, body)
	must(t, s.StoreCRL(reserved, oldList, clock()))
	must(t, s.ConfirmCRL(reserved, map[string][]byte{crlFirstURL: oldList, crlAlias: oldList}, clock()))
	old := crlRead(t, s, ref)
	targetPath, nextRef, err := s.ContinuityTarget(req)
	must(t, err)
	target.path = targetPath
	trial := old
	trial.Policy = CRLScope{Owner: targetPath, IDP: req.IDP, Aliases: req.Aliases}
	entries, err := s.CRLDecisions(ref, old.Sequence, 0, 32)
	must(t, err)
	if partition {
		trial.CRLCheckpoint = CRLCheckpoint{Scope: nextRef}
		entries = nil
	}
	// The isolated issuer uses no signing rights from the live registry.
	_, trialBody := crlPlan(t, s, target, trial, entries)
	trialList := sign(t, target, trialBody)
	_, leafBody := continuityLeafPlan(t, target, 16, req.IDP)
	trialLeaf := sign(t, target, leafBody)
	proof := ContinuityProof{
		Candidate: digest("revision two"), Operator: digest("continuity reviewer"),
		SourceChange: old.Change, SourceUses: 1, PreviousWriter: reserved.Producer, Writers: []uuid.UUID{uuid.New()},
		Exclusion: digest("exclusive isolated worker"), ParentCRL: parentList, TrialLeaf: trialLeaf, TrialCRL: trialList,
	}
	for _, probe := range []struct {
		signer          issuer
		urls            []string
		leaf, good, bad []byte
		revoked         bool
	}{
		{source, old.Policy.urls(), oldLeaf, oldList, trialList, true},
		{target, trial.Policy.urls(), trialLeaf, trialList, oldList, false},
	} {
		chain := Chain{DER: [][]byte{parent.cert.Raw, probe.signer.cert.Raw}}
		cert, err := continuityLeaf(chain, probe.leaf, clock())
		must(t, err)
		publication, err := cert.CheckPublication(probe.good, clock(), nil)
		must(t, err)
		if publication.Present != probe.revoked {
			t.Fatal("wrong signed decision")
		}
		if _, err = cert.CheckPublication(probe.bad, clock(), nil); err == nil {
			t.Fatal("the other list was accepted")
		}
		for _, u := range probe.urls {
			reading := ContinuityReading{
				Candidate: proof.Candidate, Client: req.Clients[0], URL: u,
				Leaf: sha256.Sum256(probe.leaf), Accepted: sha256.Sum256(probe.good), Rejected: sha256.Sum256(probe.bad),
			}
			reading.Report = sha256.Sum256(encode(reading.Client[:], []byte(u), reading.Leaf[:], reading.Accepted[:], reading.Rejected[:]))
			proof.Readings = append(proof.Readings, reading)
		}
	}
	return continuityCase{
		source: source, target: target, parent: parent, issued: id,
		oldLeaf: oldLeaf, oldList: oldList, req: req, proof: proof,
	}
}

func TestContinuityOfflinePreparation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, partition := range []bool{false, true} {
			t.Run(strconv.FormatBool(partition), func(t *testing.T) {
				f := initFixture(t, engine)
				s := f.open(t)
				c := newContinuityCase(t, s, f, partition)
				req, proof := c.req, c.proof
				target, scope, err := s.ContinuityTarget(req)
				must(t, err)
				if (scope == req.SourceScope) == partition {
					t.Fatal("wrong counter scope")
				}
				if _, err = s.RegisterPath(req.Target, req.KeyRef, req.Anchor, req.Intermediates, clock()); err != ErrConflict {
					t.Fatal("reused a reserved name by default", err)
				}
				old := crlRead(t, s, req.SourceScope)
				prepared, err := s.PrepareContinuity(req, proof, clock())
				must(t, err)
				if prepared != target {
					t.Fatal("candidate path changed")
				}
				must(t, s.Close())
				s = f.open(t)
				must(t, s.RecheckContinuity(target, req.Source.Generation, scope, proof.Candidate, clock()))
				if ok, err := s.CheckParent(target, clock()); err != nil || !ok {
					t.Fatal("archived target cannot be checked", err)
				}
				r, _ := continuityLeafPlan(t, c.target, 17, req.IDP)
				r.Publication = scope
				if _, err = s.Reserve(r); err != ErrConflict {
					t.Fatal("offline candidate obtained issue rights", err)
				}
				if _, err = s.RegisterCRLScope(CRLScope{Owner: target, IDP: crlNextURL}); err != ErrConflict {
					t.Fatal("offline candidate obtained publication rights", err)
				}
				issued, err := s.Resolve("15", uuid.Nil)
				must(t, err)
				receipt, err := s.Receipt(issued.ID)
				must(t, err)
				if issued.ID != c.issued || issued.Request.Path != req.Source || !bytes.Equal(receipt.Leaf, c.oldLeaf) {
					t.Fatal("historical issuance changed")
				}
				assertCRLProof(t, s, old, c.oldList)
				if err = s.RecheckContinuity(target, req.Source.Generation, scope, digest("another revision"), clock()); err == nil {
					t.Fatal("dossier transferred to another revision")
				}
				if err = s.RecheckContinuity(target, req.Source.Generation, scope, proof.Candidate, clock().Add(10*time.Minute)); err == nil {
					t.Fatal("expired CRL treated as current")
				}
				crlPublish(t, s, c.source, req.SourceScope)
				if err = s.RecheckContinuity(target, req.Source.Generation, scope, proof.Candidate, clock()); err != ErrConflict {
					t.Fatal("stale dossier accepted after publication", err)
				}
			})
		}
	})
}
