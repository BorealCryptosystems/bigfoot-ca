// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func backupLimits() RecoveryLimits {
	return RecoveryLimits{MaxRows: 2000, MaxFiles: 64, MaxBytes: 32 << 20, MaxOpen: 32, MaxScopes: 10}
}

func restoreEvidence(f, last FrozenInventory, attempt uuid.UUID) RestoreProof {
	return RestoreProof{
		Inventory: f.Digest(), Final: last, FinalSeal: last.Digest(), Attempt: attempt, At: clock(),
		Coverage:     digest("final freeze and all writes covered"),
		Exclusion:    digest("old producers stopped and original isolated"),
		Confirmation: digest("operator confirmed recovery"), Actor: digest("recovery operator"),
	}
}

func recoveryStore(t *testing.T, target string, c Config, id uuid.UUID) *Store {
	t.Helper()
	s, err := OpenRecovery(target, c, id)
	must(t, err)
	s.now = clock
	t.Cleanup(func() {
		if err := s.Close(); err != nil && err != ErrClosed {
			t.Error(err)
		}
	})
	return s
}

func TestRestoreGuardedEffects(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		a, _ := plan(t, e, 41, "uncommitted")
		b, tbs := plan(t, e, 42, "after signature")
		cancelled, err := s.Reserve(a)
		must(t, err)
		id, err := s.Reserve(b)
		must(t, err)
		f := describeGuard(t, g, s, id, guardBinding(s))
		winning, err := g.engage(t.Context(), f)
		must(t, err)
		must(t, f.dispatch(t.Context()))
		leaf := sign(t, e, tbs)
		g.release(winning)
		archive := filepath.Join(t.TempDir(), "frozen")
		target := filepath.Join(t.TempDir(), "isolated")
		attempt := uuid.New()
		l := backupLimits()
		if _, err = FreezeBackup(t.Context(), site.dir, archive, site.c, l); err == nil {
			t.Fatal("accepted active source")
		}
		must(t, s.Close())
		frozen, err := FreezeBackup(t.Context(), site.dir, archive, site.c, l)
		must(t, err)
		if len(frozen.Open) != 2 {
			t.Fatal("missing obligations")
		}
		must(t, BeginRestore(t.Context(), archive, target, frozen, attempt, l))
		must(t, BeginRestore(t.Context(), archive, target, frozen, attempt, l))
		if err = BeginRestore(t.Context(), archive, target, frozen, uuid.New(), l); err == nil {
			t.Fatal("substituted attempt")
		}
		if _, err = Resume(target, site.c.Site, site.csr, site.prove); err == nil {
			t.Fatal("reinitialized held site")
		}
		p := restoreEvidence(frozen, frozen, attempt)
		next, err := ResumeRestore(t.Context(), target, p, l)
		must(t, err)
		if next.Epoch != site.c.Epoch+1 {
			t.Fatal("wrong epoch")
		}
		again, err := ResumeRestore(t.Context(), target, p, l)
		must(t, err)
		if next != again {
			t.Fatal("advanced epoch twice")
		}
		if err = FinishRestore(t.Context(), target, next, attempt, clock()); err == nil {
			t.Fatal("accepted unresolved commitment")
		}
		s = recoveryStore(t, target, next, attempt)
		g = guardOpen(t, s)
		observeState(t, g, s, cancelled, EffectRejected)
		observeState(t, g, s, id, EffectUncertain)
		x, _ := plan(t, e, 43, "forbidden")
		if _, err = s.Reserve(x); err == nil {
			t.Fatal("new reservation during recovery")
		}
		proof := recovery(t, g, s, id)
		proof.Leaf = leaf
		if _, err = g.Reconcile(s, proof); err != nil {
			t.Fatal(err)
		}
		observeState(t, g, s, id, EffectIssued)
		must(t, s.Close())
		must(t, FinishRestore(t.Context(), target, next, attempt, clock()))
		must(t, FinishRestore(t.Context(), target, next, attempt, clock()))
		if _, err = OpenRecovery(target, next, attempt); err == nil {
			t.Fatal("reopened finished recovery")
		}
		if _, err = Open(target, site.c); err == nil {
			t.Fatal("old epoch accepted")
		}
		site.c = next
		site.dir = target
		s = site.open(t)
		g = guardOpen(t, s)
		observeState(t, g, s, id, EffectIssued)
		if _, err = s.Reserve(a); err == nil {
			t.Fatal("released cancelled serial")
		}
		must(t, s.Close())
		if _, err = FreezeBackup(t.Context(), target, filepath.Join(t.TempDir(), "next"), next, l); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRestorePublication(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, crlFirstURL)
		rev, _ := crlIssue(t, s, e, ref, 41)
		rev.Reason = 1
		must(t, s.RecordRevocation(rev))
		published := crlPublish(t, s, e, ref)
		must(t, s.Close())
		archive := filepath.Join(t.TempDir(), "archive")
		l := backupLimits()
		old, err := FreezeBackup(t.Context(), site.dir, archive, site.c, l)
		must(t, err)
		if old.Blocks != 1 || len(old.Scopes) != 1 || old.Scopes[0].Published.Number != "1" {
			t.Fatal("wrong frozen facts")
		}
		s = site.open(t)
		r, _ := crlPrepare(t, s, e, ref)
		must(t, s.ReserveCRL(r))
		must(t, s.Close())
		final, err := FreezeBackup(t.Context(), site.dir, filepath.Join(t.TempDir(), "last"), site.c, l)
		must(t, err)
		target := filepath.Join(t.TempDir(), "target")
		attempt := uuid.New()
		must(t, BeginRestore(t.Context(), archive, target, old, attempt, l))
		good := restoreEvidence(old, final, attempt)
		obs := HistoricalList{Scope: ref, URL: crlFirstURL, DER: published}
		for _, change := range []func(*RestoreProof){
			func(p *RestoreProof) { p.Confirmation = Digest{} },
			func(p *RestoreProof) { p.Exclusion = Digest{} },
			func(p *RestoreProof) { p.Coverage = Digest{}; p.Observations = []HistoricalList{obs} },
			func(p *RestoreProof) { p.Final = old },
			func(p *RestoreProof) { p.Final.BlockHistory = digest("different"); p.FinalSeal = p.Final.Digest() },
			func(p *RestoreProof) { p.Final.Scopes = nil; p.FinalSeal = p.Final.Digest() },
			func(p *RestoreProof) {
				p.Final.Scopes[0].Reserved = "730750818665451459101842416358141509827966271487"
				p.FinalSeal = p.Final.Digest()
			},
			func(p *RestoreProof) { o := obs; o.URL = crlNextURL; p.Observations = []HistoricalList{o} },
			func(p *RestoreProof) {
				o := obs
				o.DER = bytes.Clone(o.DER)
				o.DER[len(o.DER)-1] ^= 1
				p.Observations = []HistoricalList{o}
			},
		} {
			copy := good
			copy.Final.Scopes = append([]FrozenScope(nil), final.Scopes...)
			change(&copy)
			if _, err = ResumeRestore(t.Context(), target, copy, l); err == nil {
				t.Fatal("accepted unsupported recovery")
			}
		}
		state, err := RestoreState(target, attempt)
		must(t, err)
		if state.Phase != RestoreSuspended {
			t.Fatal("hold missing")
		}
		next, err := ResumeRestore(t.Context(), target, good, l)
		must(t, err)
		if _, err = Open(target, next); err == nil {
			t.Fatal("opened held site")
		}
		if err = FinishRestore(t.Context(), target, next, attempt, clock()); err == nil {
			t.Fatal("reopened without signer")
		}
		s = recoveryStore(t, target, next, attempt)
		h := crlRead(t, s, ref)
		if h.Reserved != "2" || h.Pending != nil || h.Term != r.Term+1 || h.Phase != CRLRepublishing {
			t.Fatal("lost bound")
		}
		g := guardOpen(t, s)
		a, tbs := crlPublishGrant(t, s, e, ref)
		if a.Reservation.Number != "3" {
			t.Fatal("wrong successor")
		}
		der := crlGuardSign(t, g, s, e, a, tbs)
		read, err := g.ReadbackCRL(s, a, crlFirstURL)
		must(t, err)
		if !bytes.Equal(der, read) {
			t.Fatal("wrong readback")
		}
		if _, err = g.DistributionCRL(s, crlFirstURL); err == nil {
			t.Fatal("served before opening")
		}
		must(t, g.ConfirmCRL(t.Context(), s, a, map[string][]byte{crlFirstURL: read}))
		must(t, s.Close())
		if err = FinishRestore(t.Context(), target, next, attempt, clock().Add(time.Hour)); err == nil {
			t.Fatal("accepted expired list")
		}
		must(t, FinishRestore(t.Context(), target, next, attempt, clock()))
		site.dir, site.c = target, next
		s = site.open(t)
		got, err := s.PublishedCRL(ref, clock())
		must(t, err)
		if !bytes.Equal(got, read) {
			t.Fatal("changed published bytes")
		}
		must(t, s.Close())
		again, err := FreezeBackup(t.Context(), target, filepath.Join(t.TempDir(), "next"), next, l)
		must(t, err)
		if again.BlockHistory != old.BlockHistory || again.Scopes[0].Decisions != old.Scopes[0].Decisions {
			t.Fatal("lost blocks or decisions")
		}
	})
}

func TestRestoreDamagedArchive(t *testing.T) {
	site := initFixture(t, Bolt)
	archive := filepath.Join(t.TempDir(), "frozen")
	target := filepath.Join(t.TempDir(), "isolated")
	l := backupLimits()
	frozen, err := FreezeBackup(t.Context(), site.dir, archive, site.c, l)
	must(t, err)
	attempt := uuid.New()
	must(t, os.Truncate(filepath.Join(archive, backupLedger), 1))
	if err = BeginRestore(t.Context(), archive, target, frozen, attempt, l); err == nil {
		t.Fatal("accepted truncation")
	}
	state, err := RestoreState(target, attempt)
	must(t, err)
	if state.Phase != RestoreSuspended {
		t.Fatal("lost hold")
	}
	if _, err = Open(target, site.c); err == nil {
		t.Fatal("opened damaged archive")
	}
}

func TestRestoreLaterPublication(t *testing.T) {
	site := initFixture(t, Bolt)
	s := site.open(t)
	e := guardIssuer(t, s, site)
	ref := crlRegister(t, s, e, crlFirstURL)
	must(t, s.Close())
	dir := t.TempDir()
	archive, target := filepath.Join(dir, "original"), filepath.Join(dir, "target")
	l := backupLimits()
	old, err := FreezeBackup(t.Context(), site.dir, archive, site.c, l)
	must(t, err)
	s = site.open(t)
	_, tbs := crlPrepare(t, s, e, ref)
	published := crlPublish(t, s, e, ref)
	other := sign(t, e, tbs)
	if bytes.Equal(other, published) {
		t.Fatal("fixture must present distinct DER")
	}
	must(t, s.Close())
	final, err := FreezeBackup(t.Context(), site.dir, filepath.Join(dir, "new"), site.c, l)
	must(t, err)
	id := uuid.New()
	must(t, BeginRestore(t.Context(), archive, target, old, id, l))
	proof := restoreEvidence(old, final, id)
	if _, err = ResumeRestore(t.Context(), target, proof, l); err == nil {
		t.Fatal("missing newer published bytes")
	}
	proof.Observations = []HistoricalList{{Scope: ref, URL: crlFirstURL, DER: other}}
	if _, err = ResumeRestore(t.Context(), target, proof, l); err == nil {
		t.Fatal("conflicting DER at same number")
	}
	proof.Observations[0].DER = published
	next, err := ResumeRestore(t.Context(), target, proof, l)
	must(t, err)
	s = recoveryStore(t, target, next, id)
	h := crlRead(t, s, ref)
	if h.Reserved != "1" || h.Phase != CRLRepublishing {
		t.Fatal("newer number lost")
	}
	must(t, s.Close())
	if _, err = Open(target, next); err == nil {
		t.Fatal("newer list used as current")
	}
	proof.Actor = digest("another operator")
	if _, err = ResumeRestore(t.Context(), target, proof, l); err == nil {
		t.Fatal("changed approval on retry")
	}
}

func TestRestorePeerCoverage(t *testing.T) {
	site, peer := initFixture(t, Bolt), initFixture(t, Bolt)
	s, other := site.open(t), peer.open(t)
	e := guardIssuer(t, other, peer)
	guardOpen(t, s, other)
	must(t, s.Close())
	must(t, other.Close())
	dir := t.TempDir()
	archive, target := filepath.Join(dir, "frozen"), filepath.Join(dir, "isolated")
	l := backupLimits()
	f, err := FreezeBackup(t.Context(), site.dir, archive, site.c, l)
	must(t, err)
	id := uuid.New()
	must(t, BeginRestore(t.Context(), archive, target, f, id, l))
	proof := restoreEvidence(f, f, id)
	if _, err = ResumeRestore(t.Context(), target, proof, l); err == nil {
		t.Fatal("missing common block evidence")
	}
	proof.PeerEvidence = map[uuid.UUID]Digest{peer.c.Site.Domain: digest("independent peer commitment and block inventory")}
	next, err := ResumeRestore(t.Context(), target, proof, l)
	must(t, err)
	s = recoveryStore(t, target, next, id)
	other = peer.open(t)
	guardOpen(t, s, other)
	r, _ := plan(t, e, 63, "peer")
	if _, err = other.Reserve(r); err != ErrConflict {
		t.Fatal("ordinary peer mutation during active recovery", err)
	}
	must(t, s.Close())
	must(t, other.Close())
	must(t, FinishRestore(t.Context(), target, next, id, clock()))
}

func TestRestoreOperatorBoundaries(t *testing.T) {
	site := initFixture(t, Bolt)
	s := site.open(t)
	e := guardIssuer(t, s, site)
	r, _ := plan(t, e, 63, "pending")
	_, err := s.Reserve(r)
	must(t, err)
	must(t, s.Close())
	l := backupLimits()
	dir := t.TempDir()
	archive, target := filepath.Join(dir, "frozen"), filepath.Join(dir, "isolated")
	short := l
	short.MaxRows = 1
	if _, err = FreezeBackup(t.Context(), site.dir, filepath.Join(dir, "short"), site.c, short); err == nil {
		t.Fatal("ignored bound")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = FreezeBackup(ctx, site.dir, archive, site.c, l); err != context.Canceled {
		t.Fatal("cancelled freeze", err)
	}
	f, err := FreezeBackup(t.Context(), site.dir, archive, site.c, l)
	must(t, err)
	id := uuid.New()
	must(t, BeginRestore(t.Context(), archive, target, f, id, l))
	proof := restoreEvidence(f, f, id)
	proof.Coverage = Digest{}
	if _, err = ResumeRestore(t.Context(), target, proof, l); err == nil {
		t.Fatal("missing final proof")
	}
	// An independent initialization does not delete or satisfy the old obligations.
	replacement := initFixture(t, Bolt)
	owner := replacement.open(t)
	fresh := guardIssuer(t, owner, replacement)
	if replacement.c.Site.Authority == site.c.Site.Authority || replacement.c.PublicKey == site.c.PublicKey ||
		bytes.Equal(fresh.cert.Raw, e.cert.Raw) {
		t.Fatal("replacement reused previous authority")
	}
	state, err := RestoreState(target, id)
	must(t, err)
	if state.Phase != RestoreSuspended || len(f.Open) != 1 || f.Open[0].State != EffectReserved {
		t.Fatal("unknown obligations erased")
	}
	for _, file := range []string{bindingFile, sealedFile, configFile} {
		must(t, publish(target, file, site.c))
	}
	if _, err = Open(target, site.c); err == nil {
		t.Fatal("copied markers lifted hold")
	}
}
