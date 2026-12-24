//go:build go1.27

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/smallstep/nosql"
)

type signedRecoveryRequests struct {
	store         nosql.DB
	orders        atomic.Int32
	finalizations atomic.Int32
	loseResponse  atomic.Bool
}

func (s *signedRecoveryRequests) snapshot() [2]int32 {
	return [2]int32{s.orders.Load(), s.finalizations.Load()}
}

func (s *signedRecoveryRequests) observe(server *httptest.Server) {
	s.store = authority.MustFromContext(server.Config.BaseContext(nil)).GetDatabase().(nosql.DB)
	next := server.Config.Handler
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/acme/test/new-order" {
			s.orders.Add(1)
		}
		if strings.HasSuffix(r.URL.Path, "/finalize") {
			s.finalizations.Add(1)
			if s.loseResponse.Swap(false) {
				// Run the real handler to completion, then drop its response.
				next.ServeHTTP(httptest.NewRecorder(), r)
				panic(http.ErrAbortHandler)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Compare the business rows independently of the HTTP observations.
// One-time nonces are deliberately outside this snapshot.
func (s *signedRecoveryRequests) state(t *testing.T) [32]byte {
	t.Helper()
	h := sha256.New()
	for _, table := range []string{
		"acme_order_core_v3", "acme_order_state_v3", "acme_order_lifecycle_v3",
		"acme_order_replacements", "acme_accounts", "acme_authzs", "acme_challenges",
		"acme_certs", "acme_serial_certs_index", "x509_certs",
	} {
		entries, err := s.store.List([]byte(table))
		if err != nil {
			t.Fatalf("reading %s: %v", table, err)
		}
		if (table == "acme_certs" || table == "acme_order_core_v3") && len(entries) == 0 {
			t.Fatalf("empty evidence table %s", table)
		}
		for _, e := range entries {
			for _, data := range [][]byte{[]byte(table), e.Key, e.Value} {
				h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(data))))
				h.Write(data)
			}
		}
	}
	return [32]byte(h.Sum(nil))
}

func exerciseSignedReplacement(t *testing.T, obs *signedRecoveryRequests, invoke func(...string) error,
	server, webroot, service, anchor, account, accountPass, path, proof string, previous *x509.Certificate, der []byte,
) {
	t.Helper()
	endpoint := server + "/acme/test/directory"
	client, err := cautils.OpenKEMACMEAccount(endpoint, account, accountPass, clientca.WithNoDefaultIdentity(), clientca.WithRootFile(service))
	if err != nil {
		t.Fatal("opening existing account")
	}
	id, err := acme.ARIIdentifier(previous)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(acmeapi.NewOrderRequest{
		Identifiers: []acme.Identifier{{Type: acme.IP, Value: "127.0.0.1"}},
		Replaces:    &id,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := obs.snapshot()
	initial := obs.state(t)
	if err := invoke("acme", "renewal-info", "--acme="+endpoint, "--root="+service, "--json", path+".pem"); err != nil {
		t.Fatal(err)
	}
	if obs.state(t) != initial || obs.snapshot() != before {
		t.Fatal("ARI lookup mutated an order or certificate")
	}
	order, err := client.NewTrackedOrderContext(t.Context(), payload)
	if err != nil || order.Replaces != id {
		t.Fatal("replacement was not acknowledged")
	}
	ref := path + ".replacement.order"
	if err := os.WriteFile(ref, []byte(order.ID), 0600); err != nil {
		t.Fatal(err)
	}
	recoverLeaf := func(verb []string, destination, predecessor string) error {
		args := slices.Concat(verb, []string{
			"--acme=" + endpoint, "--root=" + service, "--ca-root=" + anchor,
			"--acme-account-file=" + account, "--acme-account-password-file=" + accountPass,
			"--order-file=" + ref, "--kty=OKP",
		})
		if predecessor != "" {
			args = append(args, "--previous-certificate="+predecessor)
		}
		return invoke(append(args, "127.0.0.1", destination, proof)...)
	}
	verbs := [][]string{{"acme", "order", "retrieve"}, {"certificate", "--retrieve-order"}}
	if recoverLeaf(verbs[0], path+".pending", path+".pem") == nil {
		t.Fatal("installed an incomplete replacement")
	}
	if _, err := os.Stat(path + ".pending"); !os.IsNotExist(err) {
		t.Fatal("pending order wrote an output")
	}
	for _, resource := range order.AuthorizationURLs {
		auth, err := client.GetAuthz(resource)
		if err != nil {
			t.Fatal("reading authorization")
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		i := slices.IndexFunc(auth.Challenges, func(c *acme.Challenge) bool { return c.Type == acme.HTTP01 })
		if i < 0 {
			t.Fatal("missing HTTP-01 challenge")
		}
		ch := auth.Challenges[i]
		if !filepath.IsLocal(ch.Token) || filepath.Base(ch.Token) != ch.Token {
			t.Fatal("invalid challenge token")
		}
		answer, err := acme.KeyAuthorization(ch.Token, client.Key)
		if err != nil {
			t.Fatal("creating HTTP-01 answer")
		}
		dir := filepath.Join(webroot, ".well-known", "acme-challenge")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, ch.Token)
		if err := os.WriteFile(file, []byte(answer), 0600); err != nil {
			t.Fatal("writing HTTP-01 answer")
		}
		if err := client.ValidateChallenge(ch.URL); err != nil {
			t.Fatal("validating HTTP-01")
		}
		if err := os.Remove(file); err != nil {
			t.Fatal("removing HTTP-01 answer")
		}
	}
	ready, err := client.GetOrder(order.ID)
	if err != nil || ready.Status != acme.StatusReady {
		t.Fatal("replacement not ready")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	obs.loseResponse.Store(true)
	if client.FinalizeOrder(order.FinalizeURL, csr) == nil || obs.loseResponse.Load() {
		t.Fatal("finalize response was not lost")
	}
	issued, err := client.GetOrder(order.ID)
	if err != nil || issued.Status != acme.StatusValid || issued.Replaces != id {
		t.Fatal("replacement not committed")
	}
	chain, err := client.GetSignedCertificateChain(issued.CertificateURL, 1<<20)
	if err != nil || len(chain) == 0 || bytes.Equal(chain[0], previous.Raw) {
		t.Fatal("reading distinct replacement")
	}
	committed := obs.state(t)
	for _, verb := range verbs {
		for _, bad := range []string{"", path + ".signed", anchor} {
			if recoverLeaf(verb, path+".mismatch", bad) == nil {
				t.Fatal("accepted wrong predecessor")
			}
			if _, err := os.Stat(path + ".mismatch"); !os.IsNotExist(err) {
				t.Fatal("installed mismatched replacement")
			}
		}
		out := path + ".replacement." + verb[0]
		if err := recoverLeaf(verb, out, path+".pem"); err != nil {
			t.Fatal(err)
		}
		actual, err := os.ReadFile(out)
		if err != nil || !bytes.Equal(actual, compositeBundle(compositeAPIChain(chain))) {
			t.Fatal("recovered chain differs from original")
		}
	}
	after := obs.snapshot()
	if after[0]-before[0] != 1 || after[1]-before[1] != 1 || obs.state(t) != committed {
		t.Fatal("replacement was submitted more than once")
	}
	t.Log("replacement committed, finalize response lost, both recovery commands returned the original chain with no further order or finalize")
}
