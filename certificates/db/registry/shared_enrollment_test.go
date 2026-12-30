// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bufio"
	"bytes"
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
}

func TestSharedEnrollmentProcesses(t *testing.T) {
	if role := os.Getenv("BIGFOOT_REGISTRY_CHILD"); role != "" {
		runEnrollmentProcess(t, role)
		return
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			for _, interrupted := range []bool{false, true} {
				t.Run(fmt.Sprintf("interrupted=%t", interrupted), func(t *testing.T) {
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
						return enrollmentProcessInput{Config: f.c, Own: own, PrivateKey: der, Interrupted: interrupted}
					}
					inputA, inputB := makeInput("process A"), makeInput("process B")
					inputB.Pending = inputA.Own
					a := startRegistryProcess(t, "TestSharedEnrollmentProcesses", target.Name, "A", inputA)
					if event := a.event(t); event != "reserved" {
						t.Fatal("A did not reach signer after reservation:", event)
					}
					b := startRegistryProcess(t, "TestSharedEnrollmentProcesses", target.Name, "B", inputB)
					if b.event(t) != "independent-completed" {
						t.Fatal("B did not progress independently")
					}
					if interrupted {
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
	csr, err := s.EnrollCSR(in.Own, create)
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
	if in.Interrupted {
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
	fmt.Printf("REGISTRY completed %x\n", sha256.Sum256(observed))
}
