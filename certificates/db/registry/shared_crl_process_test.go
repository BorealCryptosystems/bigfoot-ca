// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

type crlProcessInput struct {
	Config                    Config
	Replica                   uuid.UUID
	Certificates, PrivateKeys [][]byte
	Paths                     []Path
	Scopes                    []Digest
	Grants                    []PublicationAuthorization
	TBS                       [][]byte
	Revocation                RevocationAuthorization
	ExpectFenced              bool
}

func TestSharedCRLProcesses(t *testing.T) {
	if role := os.Getenv("BIGFOOT_REGISTRY_CHILD"); role != "" {
		runCRLProcess(t, role)
		return
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			for _, name := range []string{"completed", "interrupted", "superseded"} {
				t.Run(name, func(t *testing.T) {
					f, s := sharedFixture(t, target)
					first := guardIssuer(t, s, f)
					second := crlSecond(t, s)
					scopes := []Digest{crlRegister(t, s, first, crlFirstURL), crlRegister(t, s, second, crlNextURL)}
					revocation, _ := crlIssue(t, s, first, scopes[0], 908)
					in := crlProcessInput{Config: f.c, Replica: uuid.New(), Scopes: scopes, Revocation: crlRevokeGrant(t, s, revocation), ExpectFenced: name == "superseded"}
					for i, e := range []issuer{first, second} {
						key, err := x509.MarshalPKCS8PrivateKey(e.key)
						must(t, err)
						in.PrivateKeys = append(in.PrivateKeys, key)
						in.Certificates = append(in.Certificates, e.cert.Raw)
						in.Paths = append(in.Paths, e.path)
						grant, tbs := crlPublishGrant(t, s, e, scopes[i])
						in.Grants = append(in.Grants, grant)
						in.TBS = append(in.TBS, tbs)
					}
					idA := in.Replica
					a := startRegistryProcess(t, "TestSharedCRLProcesses", target.Name, "A", in)
					wantProcessEvent(t, a, "ready")
					in.Replica = uuid.New()
					b := startRegistryProcess(t, "TestSharedCRLProcesses", target.Name, "B", in)
					wantProcessEvent(t, b, "ready")
					a.commandInput(t, "first")
					wantProcessEvent(t, a, "signer-started")
					b.commandInput(t, "independent")
					wantProcessEvent(t, b, "independent-and-revoked")
					if name != "completed" {
						if name == "interrupted" {
							must(t, a.command.Process.Kill())
							if err := <-a.exit; err == nil {
								t.Fatal("killed process reported success")
							}
						}
						// Starting a different replica must not clear A's reservation.
						h := crlRead(t, s, scopes[0])
						if h.Pending == nil || h.Reserved != "1" {
							t.Fatal("pending reservation lost")
						}
						in.Replica = idA
						restarted := startRegistryProcess(t, "TestSharedCRLProcesses", target.Name, "restart", in)
						wantProcessEvent(t, restarted, "ready")
						restarted.commandInput(t, "stop")
						must(t, <-restarted.exit)
						h = crlRead(t, s, scopes[0])
						if h.Pending != nil || h.Reserved != "1" {
							t.Fatal("old incarnation not retired with number retained")
						}
						if name == "superseded" {
							a.commandInput(t, "release")
							wantProcessEvent(t, a, "late-proof-retained")
							must(t, s.run(false, func(tx transaction) error {
								der, err := tx.get(s.config.index("crl-late-result", scopes[0][:], []byte("1")))
								if err != nil {
									return err
								}
								list, err := x509.ParseRevocationList(der)
								if err != nil {
									return err
								}
								if list.Number.String() != "1" {
									return ErrInvalid
								}
								return list.CheckSignatureFrom(first.cert)
							}))
							a.commandInput(t, "stop")
							must(t, <-a.exit)
						}
					} else {
						a.commandInput(t, "release")
						wantProcessEvent(t, a, "published-first")
						h := crlRead(t, s, scopes[0])
						if h.Published.Covered != 0 || h.Sequence != 1 || s.CheckPublicationEvidence(scopes[0]) == nil {
							t.Fatal("concurrent revocation lost")
						}
						a.commandInput(t, "stop")
						must(t, <-a.exit)
					}
					b.commandInput(t, "followup")
					wantProcessEvent(t, b, "published-successor")
					b.commandInput(t, "stop")
					must(t, <-b.exit)
					h := crlRead(t, s, scopes[0])
					if h.Published.Number != "2" || h.Published.Covered != 1 || h.Pending != nil {
						t.Fatal("wrong successor proof")
					}
					must(t, s.CheckPublicationEvidence(scopes[0]))
				})
			}
		})
	}
}

func wantProcessEvent(t *testing.T, p *registryProcess, want string) {
	t.Helper()
	if event := p.event(t); event != want {
		t.Fatalf("process event %q, want %q", event, want)
	}
}

func runCRLProcess(t *testing.T, role string) {
	raw, err := os.ReadFile(os.Getenv("BIGFOOT_REGISTRY_INPUT"))
	must(t, err)
	var in crlProcessInput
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
	var owners []issuer
	for i, raw := range in.Certificates {
		cert, err := x509.ParseCertificate(raw)
		must(t, err)
		key, err := x509.ParsePKCS8PrivateKey(in.PrivateKeys[i])
		must(t, err)
		owners = append(owners, issuer{cert: cert, key: key.(*ecdsa.PrivateKey), path: in.Paths[i]})
	}
	fmt.Println("REGISTRY ready")
	commands := bufio.NewScanner(os.Stdin)
	for commands.Scan() {
		switch commands.Text() {
		case "first":
			_, err := g.SignCRL(t.Context(), s, in.Grants[0], func() ([]byte, error) {
				fmt.Println("REGISTRY signer-started")
				if !commands.Scan() || commands.Text() != "release" {
					return nil, ErrClosed
				}
				return guardSign(owners[0], in.TBS[0])
			})
			if in.ExpectFenced {
				if !errors.Is(err, ErrUncertain) {
					t.Fatal("late result did not fail closed", err)
				}
				if _, err := g.ReadbackCRL(s, in.Grants[0], crlFirstURL); err == nil {
					t.Fatal("late result became deliverable")
				}
				fmt.Println("REGISTRY late-proof-retained")
				continue
			}
			must(t, err)
			der, err := g.ReadbackCRL(s, in.Grants[0], crlFirstURL)
			must(t, err)
			must(t, g.ConfirmCRL(t.Context(), s, in.Grants[0], map[string][]byte{crlFirstURL: der}))
			fmt.Println("REGISTRY published-first")
		case "independent":
			duplicate := in.Grants[0]
			duplicate.Reservation.Producer = uuid.New()
			if _, err := g.SignCRL(t.Context(), s, duplicate, func() ([]byte, error) { t.Fatal("duplicate provider call"); return nil, ErrConflict }); err != ErrConflict && err != ErrBusy {
				t.Fatal("same scope not serialized", err)
			}
			der := crlGuardSign(t, g, s, owners[1], in.Grants[1], in.TBS[1])
			must(t, g.ConfirmCRL(t.Context(), s, in.Grants[1], map[string][]byte{crlNextURL: der}))
			_, err := g.Revoke(t.Context(), s, in.Revocation)
			must(t, err)
			fmt.Println("REGISTRY independent-and-revoked")
		case "followup":
			grant, tbs := crlPublishGrant(t, s, owners[0], in.Scopes[0])
			if grant.Reservation.Number != "2" {
				t.Fatal("consumed number reused")
			}
			der := crlGuardSign(t, g, s, owners[0], grant, tbs)
			must(t, g.ConfirmCRL(t.Context(), s, grant, map[string][]byte{crlFirstURL: der}))
			must(t, s.CheckPublicationEvidence(in.Scopes[0]))
			fmt.Println("REGISTRY published-successor")
		case "stop":
			return
		default:
			t.Fatal("unexpected process barrier", role)
		}
	}
	t.Fatal("process commands ended early")
}
