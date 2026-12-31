// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

type decisionProcessInput struct {
	Config      Config
	Replica     uuid.UUID
	Proposal    Proposal
	Candidate   Digest
	Certificate []byte
	PrivateKey  []byte
	Path        Path
}

func TestSharedDecisionProcesses(t *testing.T) {
	if role := os.Getenv("BIGFOOT_REGISTRY_CHILD"); role != "" {
		runDecisionProcess(t, role)
		return
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			f, s := sharedFixture(t, target)
			e := guardIssuer(t, s, f)
			aID, bID := uuid.New(), uuid.New()
			q := revisionInput(f, e.path)
			q.Spec.Bindings[0].Provisioner = "provisioner"
			q.Replicas = &ReplicaRequirement{Members: []uuid.UUID{aID, bID}, MaxAgeSeconds: 60}
			ref, err := s.PrepareRevision(q, clock())
			must(t, err)
			private, err := x509.MarshalPKCS8PrivateKey(e.key)
			must(t, err)
			input := decisionProcessInput{Config: f.c, Replica: aID, Proposal: q, Candidate: ref, Certificate: e.cert.Raw, PrivateKey: private, Path: e.path}
			a := startRegistryProcess(t, "TestSharedDecisionProcesses", target.Name, "A", input)
			if event := a.event(t); event != "ready" {
				t.Fatal("A readiness failed", event)
			}
			input.Replica = bID
			b := startRegistryProcess(t, "TestSharedDecisionProcesses", target.Name, "B", input)
			if event := b.event(t); event != "ready" {
				t.Fatal("B readiness failed", event)
			}
			a.commandInput(t, "activate")
			if event := a.event(t); event != "activated" {
				t.Fatal("A activation failed", event)
			}
			b.commandInput(t, "observe")
			if event := b.event(t); event != "observed-without-activation" {
				t.Fatal("B observation failed", event)
			}
			a.commandInput(t, "sign")
			if event := a.event(t); event != "signer-started" {
				t.Fatal("A signing failed", event)
			}
			b.commandInput(t, "sign")
			if event := b.event(t); event != "delivered" {
				t.Fatal("B did not progress during A signing", event)
			}
			a.commandInput(t, "release")
			if event := a.event(t); event != "delivered" {
				t.Fatal("A delivery failed", event)
			}
			// After both deliveries, walk one new operation across the two
			// processes. Only command names cross the harness. Even the durable
			// operation ID, the approved fingerprint and the receipt must be
			// recovered independently through NoSQL.
			for _, step := range []struct {
				child  *registryProcess
				action string
			}{
				{a, "reserve-plan"}, {b, "finalize-plan"}, {a, "approve-plan"},
				{b, "confirm-plan"},
			} {
				step.child.commandInput(t, step.action)
				if got := step.child.event(t); got != step.action {
					t.Fatal(step.action, got)
				}
			}
			// Race the same approved activation. Both processes must converge
			// on one revision, including the one that lost the write race.
			releasePlanWriters(t, a, b)
			for _, child := range []*registryProcess{a, b} {
				if got := child.event(t); got != "commit-plan" {
					t.Fatal("concurrent commit", got)
				}
				child.commandInput(t, "recover-plan")
				if got := child.event(t); got != "recover-plan" {
					t.Fatal("receipt", got)
				}
			}
			loser := competeGuidedPlans(t, s, a, b, q)
			a.commandInput(t, "stop")
			b.commandInput(t, "stop")
			must(t, <-a.exit)
			must(t, <-b.exit)
			if loser == "A" {
				input.Replica = aID
			}
			restarted := startRegistryProcess(t, "TestSharedDecisionProcesses", target.Name, "restart-"+loser, input)
			if got := restarted.event(t); got != "reopened" {
				t.Fatal("losing restart", got)
			}
			must(t, <-restarted.exit)
		})
	}
}

// Both real signatures must be produced before either writer is
// released to the final storage decision. Only one proof per writer
// is permitted, including after an aborted storage transaction.
func releasePlanWriters(t *testing.T, a, b *registryProcess) {
	t.Helper()
	a.commandInput(t, "commit-plan")
	b.commandInput(t, "commit-plan")
	for _, child := range []*registryProcess{a, b} {
		if got := child.event(t); got != "proof-ready" {
			t.Fatal("proof barrier", got)
		}
	}
	a.commandInput(t, "finish-plan")
	b.commandInput(t, "finish-plan")
}

func competeGuidedPlans(t *testing.T, s *Store, a, b *registryProcess, q Proposal) string {
	t.Helper()
	base, err := s.CurrentRevision()
	must(t, err)
	q.Expected, q.Previous, q.Approval = base.Number, base.Candidate, Digest{}
	for _, alias := range []string{"A", "B"} {
		req := PlanRequest{Alias: alias, Authority: s.AuthorityID(), Epoch: s.Epoch(), Base: base, Intent: digest(alias)}
		draft, err := s.ReservePlan(t.Context(), req, digest("requester"))
		must(t, err)
		q.Policy = digest(alias)
		final, err := s.FinalizePlan(t.Context(), draft.Reference, q, digest("evidence"))
		must(t, err)
		approved, err := s.ApprovePlan(t.Context(), final.Reference, final.Fingerprint, digest("approver"))
		must(t, err)
		ref, err := s.PrepareRevision(approved.Proposal, clock())
		must(t, err)
		if ref != approved.Candidate {
			t.Fatal("proposal changed")
		}
	}
	for _, child := range []*registryProcess{a, b} {
		child.commandInput(t, "prepare-competition")
		if got := child.event(t); got != "prepared" {
			t.Fatal("competition preparation", got)
		}
	}
	releasePlanWriters(t, a, b)
	x, y := a.event(t), b.event(t)
	switch {
	case x == "commit-plan" && y == "conflict":
		return "B"
	case x == "conflict" && y == "commit-plan":
		return "A"
	default:
		t.Fatal("expected one commitment and one conflict", x, y)
	}
	return ""
}

func checkLosingRestart(t *testing.T, s *Store, g *Guard, e issuer, loser string) {
	t.Helper()
	winner := "A"
	if loser == "A" {
		winner = "B"
	}
	won, err := s.LookupPlan(winner)
	must(t, err)
	lost, err := s.LookupPlan(loser)
	must(t, err)
	head, err := s.CurrentRevision()
	must(t, err)
	if head != won.Receipt || head.Number != lost.Request.Base.Number+1 || head.Candidate != won.Candidate ||
		lost.Request.Base != won.Request.Base || lost.Receipt != (Revision{}) || lost.Candidate == won.Candidate {
		t.Fatal("inconsistent plans after restart")
	}
	if _, err := s.ApprovePlan(t.Context(), lost.Reference, lost.Fingerprint, digest("approver")); err != ErrConflict {
		t.Fatal("stale approval was not refused")
	}
	stale := activationFor(t, s, lost.Proposal, lost.Candidate, e)
	if _, err := g.Activate(t.Context(), s, stale); err != ErrConflict {
		t.Fatal("stale candidate was not refused")
	}
	current := activationFor(t, s, won.Proposal, won.Candidate, e)
	current.Expected = head
	must(t, g.CheckCurrent(t.Context(), s, current))
}

func runDecisionProcess(t *testing.T, role string) {
	raw, err := os.ReadFile(os.Getenv("BIGFOOT_REGISTRY_INPUT"))
	must(t, err)
	var in decisionProcessInput
	must(t, json.Unmarshal(raw, &in))
	engine := os.Getenv("BIGFOOT_REGISTRY_ENGINE")
	variable := "BIGFOOT_SQL_TEST_POSTGRES_DSN"
	if engine == "mysql" {
		variable = "BIGFOOT_SQL_TEST_MYSQL_DSN"
	}
	testutil.ConfigureSQLTLS(t)
	db, err := nosql.New(engine, os.Getenv(variable), nosql.WithSQLSchemaValidationOnly())
	if err != nil {
		t.Fatal("NoSQL connection failed")
	}
	s, err := OpenDatabase(db.(database.TransactionalDB), in.Config)
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	s.now = clock
	g, err := NewSharedGuard([]*Store{s}, time.Second, 8, in.Replica)
	must(t, err)
	key, err := x509.ParsePKCS8PrivateKey(in.PrivateKey)
	must(t, err)
	cert, err := x509.ParseCertificate(in.Certificate)
	must(t, err)
	e := issuer{key: key.(*ecdsa.PrivateKey), cert: cert, path: in.Path}
	if role == "restart-A" || role == "restart-B" {
		checkLosingRestart(t, s, g, e, role[len("restart-"):])
		fmt.Println("REGISTRY reopened")
		return
	}
	a := activationFor(t, s, in.Proposal, in.Candidate, e)
	must(t, g.ConfirmReplica(t.Context(), s, a, g.replicas[s]))
	fmt.Println("REGISTRY ready")
	commands := bufio.NewScanner(os.Stdin)
	var head Revision
	for commands.Scan() {
		switch commands.Text() {
		case "activate":
			head, err = g.Activate(t.Context(), s, a)
			must(t, err)
			fmt.Println("REGISTRY activated")
		case "observe":
			head, err = s.CurrentRevision()
			must(t, err)
			if head.Candidate != a.Candidate || head.Number != a.Expected.Number+1 {
				t.Fatal("wrong shared decision")
			}
			if repeated, err := g.Activate(t.Context(), s, a); err != nil || repeated != head {
				t.Fatal("same committed receipt was not observed")
			}
			a.Expected = head
			must(t, g.CheckCurrent(t.Context(), s, a))
			fmt.Println("REGISTRY observed-without-activation")
		case "sign":
			serial := uint64(6101)
			if role == "B" {
				serial++
			}
			request, tbs := plan(t, e, serial, role)
			request.Revision = head.Number
			request.Assignment = Assignment{Authority: s.AuthorityID(), Epoch: s.Epoch(), Revision: head, Path: e.path, Policy: in.Proposal.Policy}
			id, err := s.Reserve(request)
			must(t, err)
			f := describeGuard(t, g, s, id, guardBinding(s))
			_, err = g.Commit(t.Context(), f, func() ([]byte, error) {
				if role == "A" {
					fmt.Println("REGISTRY signer-started")
					if !commands.Scan() || commands.Text() != "release" {
						return nil, ErrClosed
					}
				}
				return guardSign(e, tbs)
			})
			must(t, err)
			result, err := g.Deliver(t.Context(), s, id, request.Principal)
			must(t, err)
			signed, err := x509.ParseCertificate(result.Leaf)
			must(t, err)
			must(t, signed.CheckSignatureFrom(cert))
			if signed.SerialNumber.Uint64() != serial {
				t.Fatal("wrong serial")
			}
			fmt.Println("REGISTRY delivered")
		case "reserve-plan":
			req := PlanRequest{Alias: "rotation", Authority: s.AuthorityID(), Epoch: s.Epoch(), Base: head, Intent: digest("roll policy")}
			draft, err := s.ReservePlan(t.Context(), req, digest("requester"))
			must(t, err)
			if draft.Reference.Version != 0 {
				t.Fatal("unexpected version")
			}
			fmt.Println("REGISTRY reserve-plan")
		case "finalize-plan":
			draft, err := s.LookupPlan("rotation")
			must(t, err)
			if draft.Request.Base != head {
				t.Fatal("unexpected base")
			}
			q := in.Proposal
			q.Expected, q.Previous, q.Approval = head.Number, head.Candidate, Digest{}
			q.Policy = digest("changed policy")
			reviewed, err := s.FinalizePlan(t.Context(), draft.Reference, q, digest("evidence"))
			must(t, err)
			if reviewed.Reference.Version != 1 || !present(reviewed.Fingerprint) || present(reviewed.Candidate) {
				t.Fatal("invalid review state")
			}
			fmt.Println("REGISTRY finalize-plan")
		case "approve-plan":
			reviewed, err := s.LookupPlan("rotation")
			must(t, err)
			approved, err := s.ApprovePlan(t.Context(), reviewed.Reference, reviewed.Fingerprint, digest("approver"))
			must(t, err)
			a = activationInput(t, s, approved.Proposal, e)
			if a.Candidate != approved.Candidate {
				t.Fatal("candidate differs from approval")
			}
			must(t, g.ConfirmReplica(t.Context(), s, a, g.replicas[s]))
			fmt.Println("REGISTRY approve-plan")
		case "confirm-plan":
			approved, err := s.LookupPlan("rotation")
			must(t, err)
			a = activationFor(t, s, approved.Proposal, approved.Candidate, e)
			must(t, g.ConfirmReplica(t.Context(), s, a, g.replicas[s]))
			fmt.Println("REGISTRY confirm-plan")
		case "prepare-competition":
			head, err = s.CurrentRevision()
			must(t, err)
			for _, alias := range []string{"A", "B"} {
				p, err := s.LookupPlan(alias)
				must(t, err)
				candidate := activationFor(t, s, p.Proposal, p.Candidate, e)
				must(t, g.ConfirmReplica(t.Context(), s, candidate, g.replicas[s]))
				if alias == role {
					a = candidate
				}
			}
			fmt.Println("REGISTRY prepared")
		case "commit-plan":
			prove := a.Signers[0].Prove
			a.Signers[0].Prove = func(ctx context.Context, d Digest) ([]byte, error) {
				der, err := prove(ctx, d)
				if err != nil {
					return nil, err
				}
				fmt.Println("REGISTRY proof-ready")
				if !commands.Scan() || commands.Text() != "finish-plan" {
					return nil, ErrClosed
				}
				return der, nil
			}
			committed, err := g.Activate(t.Context(), s, a)
			// Reopening the committed revision has its own fresh signer check.
			a.Signers[0].Prove = prove
			if err != nil {
				switch err {
				case database.ErrTransactionAborted:
					fmt.Println("REGISTRY transaction-aborted")
				case ErrConflict:
					fmt.Println("REGISTRY conflict")
					continue
				case ErrStore:
					fmt.Println("REGISTRY store-error")
				case ErrUncertain:
					fmt.Println("REGISTRY uncertain")
				default:
					fmt.Println("REGISTRY unexpected-error")
				}
				return
			}
			if committed.Candidate != a.Candidate || committed.Number != head.Number+1 {
				t.Fatal("wrong activation")
			}
			fmt.Println("REGISTRY commit-plan")
		case "recover-plan":
			recovered, err := s.LookupPlan("rotation")
			must(t, err)
			if recovered.Receipt != (Revision{Number: head.Number + 1, Candidate: a.Candidate}) {
				t.Fatal("lost receipt")
			}
			a.Expected = recovered.Receipt
			must(t, g.CheckCurrent(t.Context(), s, a))
			fmt.Println("REGISTRY recover-plan")
		case "stop":
			return
		default:
			t.Fatal("unexpected process barrier")
		}
	}
	t.Fatal("process commands ended early")
}
