// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

type enrollmentProcessInput struct {
	Config      Config
	Pending     Enrollment
	Own         Enrollment
	PrivateKey  []byte
	Interrupted bool
	Competing   bool
	ImportPath  bool
}

func TestSharedEnrollmentProcesses(t *testing.T) {
	if role := os.Getenv("BIGFOOT_REGISTRY_CHILD"); role != "" {
		runEnrollmentProcess(t, role)
		return
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			for _, scenario := range []string{"interrupted=false", "interrupted=true", "competing-dn", "competing-import", "authority", "simultaneous-csr"} {
				t.Run(scenario, func(t *testing.T) {
					interrupted := scenario == "interrupted=true"
					competing := scenario == "competing-dn" || scenario == "competing-import"
					opened, err := nosql.New(target.Name, target.DSN)
					must(t, err)
					t.Cleanup(func() { must(t, opened.Close()) })
					f := fixture{key: newKey(t)}
					site := Site{Authority: uuid.New(), Attempt: uuid.New(), Domain: uuid.New(), Engine: Engine(target.Name), Role: role, Schema: schema, KeyPlan: digest("initial key"), Configuration: digest("operator")}
					f.c.Site = site
					f.csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "initial"}}, f.key)
					must(t, err)
					db := opened.(database.TransactionalDB)
					must(t, PrepareDatabaseSchema(db, site))
					t.Cleanup(func() { must(t, opened.DeleteTable(databaseTable(site))) })
					f.c, err = InitializeDatabase(t.Context(), db, site, f.csr, f.prove)
					must(t, err)
					seedDB, err := nosql.New(target.Name, target.DSN, nosql.WithSQLSchemaValidationOnly())
					must(t, err)
					seed, err := OpenDatabase(seedDB.(database.TransactionalDB), f.c)
					must(t, err)
					if scenario == "authority" || scenario == "simultaneous-csr" {
						defer func() { must(t, seed.Close()) }()
						seed.now = clock
						if scenario == "authority" {
							exerciseEnrollmentDNAuthority(t, seed, f)
							return
						}
						primary(t, seed, f)
						peerDB, err := nosql.New(target.Name, target.DSN, nosql.WithSQLSchemaValidationOnly())
						must(t, err)
						peer, err := OpenDatabase(peerDB.(database.TransactionalDB), f.c)
						must(t, err)
						defer func() { must(t, peer.Close()) }()
						exerciseSimultaneousCSR(t, seed, peer)
						return
					}
					initial, err := x509.ParseCertificateRequest(f.csr)
					must(t, err)
					_, err = seed.EnrollCSR(Enrollment{ID: site.Attempt, Generation: uuid.New(), KeyRef: site.KeyPlan, SubjectDER: initial.RawSubject, SPKI: initial.RawSubjectPublicKeyInfo}, nil)
					must(t, err)
					must(t, seed.Close())
					makeInput := func(name string) enrollmentProcessInput {
						key := newKey(t)
						spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
						must(t, err)
						subject, err := asn1.Marshal(pkix.Name{CommonName: name}.ToRDNSequence())
						must(t, err)
						der, err := x509.MarshalPKCS8PrivateKey(key)
						must(t, err)
						own := Enrollment{ID: uuid.New(), Generation: uuid.New(), KeyRef: digest(name), SubjectDER: subject, SPKI: spki}
						return enrollmentProcessInput{Config: f.c, Own: own, PrivateKey: der, Interrupted: interrupted, Competing: competing}
					}
					inputA, inputB := makeInput("process A"), makeInput("process B")
					inputB.Pending = inputA.Own
					inputB.ImportPath = scenario == "competing-import"
					if competing {
						// A is suspended outside its transaction. Only B may commit this DN.
						inputB.Own.SubjectDER = inputA.Own.SubjectDER
					}
					a := startRegistryProcess(t, "TestSharedEnrollmentProcesses", target.Name, "A", inputA)
					if event := a.event(t); event != "reserved" {
						t.Fatal("A did not reach signer after reservation:", event)
					}
					b := startRegistryProcess(t, "TestSharedEnrollmentProcesses", target.Name, "B", inputB)
					if b.event(t) != "independent-completed" {
						t.Fatal("B did not progress independently")
					}
					if competing {
						a.commandInput(t, "continue")
						if a.event(t) != "late-conflict" {
							t.Fatal("late signer returned a second CSR")
						}
						must(t, <-a.exit)
						b.commandInput(t, "continue")
						if b.event(t) != "winner-unchanged" {
							t.Fatal("late signer replaced the committed request")
						}
					} else if interrupted {
						must(t, a.command.Process.Kill())
						if <-a.exit == nil {
							t.Fatal("interrupted process exited successfully")
						}
						b.commandInput(t, "continue")
						if b.event(t) != "uncertain-without-replay" {
							t.Fatal("abandoned CSR replayed")
						}
					} else {
						a.commandInput(t, "continue")
						expected := a.event(t)
						if !strings.HasPrefix(expected, "completed ") {
							t.Fatal("A did not complete")
						}
						must(t, <-a.exit)
						b.commandInput(t, "continue")
						if got := b.event(t); got != expected {
							t.Fatal("processes observed different durable CSR")
						}
					}
					must(t, <-b.exit)
				})
			}
		})
	}
}

func runEnrollmentProcess(t *testing.T, role string) {
	raw, err := os.ReadFile(os.Getenv("BIGFOOT_REGISTRY_INPUT"))
	must(t, err)
	var in enrollmentProcessInput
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
	if err != nil {
		fmt.Println("REGISTRY failed-open")
		t.Fatal("registry open failed")
	}
	t.Cleanup(func() { must(t, s.Close()) })
	key, err := x509.ParsePKCS8PrivateKey(in.PrivateKey)
	must(t, err)
	calls := 0
	create := func() ([]byte, error) {
		calls++
		if role == "A" {
			fmt.Println("REGISTRY reserved")
			if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
				return nil, err
			}
		}
		return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: in.Own.SubjectDER}, key)
	}
	forbidden := func() ([]byte, error) { t.Fatal("peer invoked an already reserved signer"); return nil, ErrConflict }
	if role == "B" {
		if _, err := s.EnrollCSR(in.Pending, forbidden); err != ErrUncertain {
			t.Fatal("pending operation not protected")
		}
	}
	if in.ImportPath {
		competeWithImport(t, s, in, key.(*ecdsa.PrivateKey), forbidden)
		return
	}
	csr, err := s.EnrollCSR(in.Own, create)
	if role == "A" && in.Competing {
		if err != ErrConflict || csr != nil || calls != 1 {
			t.Fatal("late signature was not discarded")
		}
		fmt.Println("REGISTRY late-conflict")
		return
	}
	if err != nil {
		fmt.Println("REGISTRY failed-enroll")
		t.Fatal("enrollment failed")
	}
	if calls != 1 {
		t.Fatal("wrong signer count")
	}
	if role == "A" {
		fmt.Printf("REGISTRY completed %x\n", sha256.Sum256(csr))
		return
	}
	fmt.Println("REGISTRY independent-completed")
	_, err = bufio.NewReader(os.Stdin).ReadString('\n')
	must(t, err)
	if in.Competing {
		if _, err := s.EnrollCSR(in.Pending, forbidden); err != ErrUncertain {
			t.Fatal("late operation may not be replayed")
		}
		_, saved, err := s.EnrollmentCSR(in.Own.ID)
		must(t, err)
		if !bytes.Equal(csr, saved) {
			t.Fatal("winning CSR changed")
		}
		checkFreshSharedDN(t, s, in.Pending, true)
		fmt.Println("REGISTRY winner-unchanged")
		return
	}
	if in.Interrupted {
		if state, err := s.IssuerState(in.Pending.Generation); err != ErrConflict || state != 0 {
			t.Fatal("interrupted attempt is not an issuer", state, err)
		}
		checkFreshSharedDN(t, s, in.Pending, false)
		if state, err := s.IssuerState(in.Pending.Generation); err != ErrConflict || state != 0 {
			t.Fatal("interrupted attempt gained authority", state, err)
		}
		if _, err := s.EnrollCSR(in.Pending, forbidden); err != ErrUncertain {
			t.Fatal("interrupted reservation retried")
		}
		fmt.Println("REGISTRY uncertain-without-replay")
		return
	}
	request, observed, err := s.EnrollmentCSR(in.Pending.ID)
	must(t, err)
	if !request.matches(in.Pending) {
		t.Fatal("changed request")
	}
	replay, err := s.EnrollCSR(in.Pending, forbidden)
	must(t, err)
	if !bytes.Equal(observed, replay) {
		t.Fatal("durable CSR changed")
	}
	checkFreshSharedDN(t, s, in.Pending, true)
	fmt.Printf("REGISTRY completed %x\n", sha256.Sum256(observed))
}

// Import a real chain in process B while A is outside its transaction.
// Once A returns, neither the CSR nor another import can replace the winner.
func competeWithImport(t *testing.T, s *Store, in enrollmentProcessInput, key *ecdsa.PrivateKey, forbidden func() ([]byte, error)) {
	t.Helper()
	parent := ca(t, "Independent parent", newKey(t), nil, 1)
	winner := ca(t, "process A", key, &parent, 2)
	if !bytes.Equal(winner.cert.RawSubject, in.Pending.SubjectDER) {
		t.Fatal("import is not competing for the same DN")
	}
	pin := sha256.Sum256(parent.cert.Raw)
	must(t, s.PinAnchor(parent.cert.Raw, pin, clock()))
	path, err := s.RegisterPath(in.Own.Generation, in.Own.KeyRef, pin, [][]byte{winner.cert.Raw}, clock())
	must(t, err)
	fmt.Println("REGISTRY independent-completed")
	_, err = bufio.NewReader(os.Stdin).ReadString('\n')
	must(t, err)
	if _, err := s.EnrollCSR(in.Pending, forbidden); err != ErrUncertain {
		t.Fatal("late result changed the original request")
	}
	checkFreshSharedDN(t, s, in.Pending, true)
	other := ca(t, "process A", newKey(t), &parent, 3)
	if _, err := s.RegisterPath(uuid.New(), digest("other issuer"), pin, [][]byte{other.cert.Raw}, clock()); err != ErrConflict {
		t.Fatal("competing import did not protect its name")
	}
	chain, err := s.LoadPath(path)
	must(t, err)
	if chain.KeyRef != in.Own.KeyRef || len(chain.DER) != 2 || !bytes.Equal(chain.DER[1], winner.cert.Raw) {
		t.Fatal("winning path changed")
	}
	fmt.Println("REGISTRY winner-unchanged")
}

// An explicit, independent request uses a new key and both new identifiers.
// A completed owner must stop it before the provider is called.
func checkFreshSharedDN(t *testing.T, s *Store, old Enrollment, committed bool) {
	t.Helper()
	key := newKey(t)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	must(t, err)
	fresh := Enrollment{ID: uuid.New(), Generation: uuid.New(), KeyRef: sha256.Sum256(spki), SubjectDER: old.SubjectDER, SPKI: spki}
	calls := 0
	der, err := s.EnrollCSR(fresh, func() ([]byte, error) {
		calls++
		return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: fresh.SubjectDER}, key)
	})
	if committed {
		if err != ErrConflict || der != nil || calls != 0 {
			t.Fatal("committed DN did not prevent a new signature")
		}
		return
	}
	must(t, err)
	observed, saved, err := s.EnrollmentCSR(fresh.ID)
	must(t, err)
	if calls != 1 || !observed.matches(fresh) || !bytes.Equal(saved, der) || !fresh.verifies(der) {
		t.Fatal("new request for abandoned DN did not commit exactly once")
	}
}

// Release both signed requests together on independent SQL connections.
// The native order may yield a serializable abort or a committed-name conflict.
func exerciseSimultaneousCSR(t *testing.T, a, b *Store) {
	t.Helper()
	type outcome struct {
		e   Enrollment
		der []byte
		err error
	}
	done := make(chan outcome, 2)
	signed := make(chan error, 2)
	release := make(chan struct{})
	defer close(release)
	for _, s := range []*Store{a, b} {
		e, key := freshEnrollment(t, "Concurrent issuer")
		go func() {
			der, err := s.EnrollCSR(e, func() ([]byte, error) {
				raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: e.SubjectDER}, key)
				signed <- err
				<-release
				return raw, err
			})
			done <- outcome{e, der, err}
		}()
		select {
		case err := <-signed:
			must(t, err)
		case v := <-done:
			t.Fatal("preparation failed", v.err)
		case <-t.Context().Done():
			t.Fatal("cancelled before signature")
		}
	}
	release <- struct{}{}
	release <- struct{}{}
	first, second := <-done, <-done
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || !first.e.verifies(first.der) || second.der != nil ||
		(second.err != ErrConflict && second.err != database.ErrTransactionAborted) {
		t.Fatal("commit did not select one winner", first.err, second.err)
	}
	if second.err == ErrConflict {
		t.Log("simultaneous loser: name conflict")
	} else {
		t.Log("simultaneous loser: transaction aborted")
	}
	for _, s := range []*Store{a, b} {
		_, saved, err := s.EnrollmentCSR(first.e.ID)
		if err != nil || !bytes.Equal(saved, first.der) {
			t.Fatal("inconsistent winner", err)
		}
		_, saved, err = s.EnrollmentCSR(second.e.ID)
		if err != ErrUncertain || saved != nil {
			t.Fatal("losing CSR persisted", err)
		}
		if state, err := s.IssuerState(second.e.Generation); err != ErrConflict || state != 0 {
			t.Fatal("losing request acquired authority", err)
		}
	}
}
