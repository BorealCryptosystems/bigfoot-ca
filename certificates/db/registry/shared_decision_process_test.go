// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bufio"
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
			a.commandInput(t, "stop")
			b.commandInput(t, "stop")
			must(t, <-a.exit)
			must(t, <-b.exit)
		})
	}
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
		case "stop":
			return
		default:
			t.Fatal("unexpected process barrier")
		}
	}
	t.Fatal("process commands ended early")
}
