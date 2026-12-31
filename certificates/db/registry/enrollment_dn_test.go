// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func TestEnrollmentDNAuthority(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		exerciseEnrollmentDNAuthority(t, f.open(t), f)
	})
}

func freshEnrollment(t *testing.T, name string) (Enrollment, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	must(t, err)
	raw, err := asn1.Marshal(pkix.Name{CommonName: name}.ToRDNSequence())
	must(t, err)
	return Enrollment{ID: uuid.New(), Generation: uuid.New(), KeyRef: sha256.Sum256(spki), SubjectDER: raw, SPKI: spki}, key
}

// Verify the abandonment and publication boundaries on the same registry.
// A failed generation cannot grant rights before or after another key wins.
func exerciseEnrollmentDNAuthority(t *testing.T, s *Store, f fixture) {
	t.Helper()
	active := primary(t, s, f)
	const subject = "Replacement CA"
	failed, failedKey := freshEnrollment(t, subject)
	calls := 0
	der, err := s.EnrollCSR(failed, func() ([]byte, error) {
		calls++
		// A valid request with another subject cannot be used as this result.
		return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Other CA"}}, failedKey)
	})
	if err != ErrUncertain || der != nil || calls != 1 {
		t.Fatal("nonmatching CSR was not discarded", err)
	}
	refuse := func(attempt Enrollment, want error) {
		t.Helper()
		der, err := s.EnrollCSR(attempt, func() ([]byte, error) { t.Fatal("reused reserved input reached signer"); return nil, ErrConflict })
		if err != want || der != nil {
			t.Fatal("reservation outcome", err, want)
		}
	}
	refuse(failed, ErrUncertain)
	fresh, freshKey := freshEnrollment(t, subject)
	for _, field := range []string{"id", "generation", "key-reference", "public-key"} {
		candidate := fresh
		switch field {
		case "id":
			candidate.ID = failed.ID
		case "generation":
			candidate.Generation = failed.Generation
		case "key-reference":
			candidate.KeyRef = failed.KeyRef
		case "public-key":
			candidate.SPKI = failed.SPKI
		}
		refuse(candidate, ErrConflict)
	}
	root := ca(t, "Authorized parent", newKey(t), nil, 10)
	pin := sha256.Sum256(root.cert.Raw)
	must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
	abandoned := ca(t, subject, failedKey, &root, 11)
	checkDenied := func(e Enrollment, cert issuer, want error) {
		t.Helper()
		issued := sha256.Sum256(cert.cert.Raw)
		path := Path{Generation: e.Generation, Version: issued, Chain: chainDigest([]Digest{pin, issued})}
		got, err := s.RegisterPath(e.Generation, e.KeyRef, pin, [][]byte{cert.cert.Raw}, clock())
		if err != want || got != (Path{}) {
			t.Fatal("abandoned generation imported", err)
		}
		if _, err := s.LoadPath(path); err != ErrMissing {
			t.Fatal("unexpected path", err)
		}
		for _, check := range []func(transaction) error{
			func(tx transaction) error { return s.checkDNAuthority(tx, e.Generation) },
			func(tx transaction) error { return s.crlKey(tx, path) },
			func(tx transaction) error { return s.checkClosure(tx, e.Generation, Digest{}, clock()) },
		} {
			if err := s.run(false, check); err != want {
				t.Fatal("unowned generation granted authority", err)
			}
		}
		if state, err := s.IssuerState(e.Generation); err != want || state != 0 {
			t.Fatal("unowned generation reported as an issuer", state, err)
		}
		request, result, err := s.EnrollmentCSR(e.ID)
		if err != ErrUncertain || result != nil || !request.matches(e) {
			t.Fatal("lost interruption evidence", err)
		}
		if state, err := s.IssuerState(active.path.Generation); err != nil || state != decision.Active {
			t.Fatal("bootstrap issuer unavailable", state, err)
		}
		if _, err := s.LoadPath(active.path); err != nil {
			t.Fatal("active issuer unavailable", err)
		}
	}
	checkDenied(failed, abandoned, ErrConflict)
	checkInconsistentDNAuthority(t, s, failed, failedKey)

	// Hold a new request after the real signature but before the CSR commit.
	// A different import can win the DN without touching the blocked attempt.
	late, lateKey := freshEnrollment(t, subject)
	incoming, incomingKey := freshEnrollment(t, subject)
	winner := ca(t, subject, incomingKey, &root, 12)
	signed := make(chan error, 1)
	resume := make(chan struct{})
	defer close(resume)
	type outcome struct {
		csr []byte
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		der, err := s.EnrollCSR(late, func() ([]byte, error) {
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: late.SubjectDER}, lateKey)
			signed <- err
			<-resume
			return der, err
		})
		done <- outcome{der, err}
	}()
	select {
	case err := <-signed:
		must(t, err)
	case result := <-done:
		t.Fatal("concurrent request did not reach the signer", result.err)
	case <-t.Context().Done():
		t.Fatal("signature interrupted by test shutdown")
	}
	path, err := s.RegisterPath(incoming.Generation, incoming.KeyRef, pin, [][]byte{winner.cert.Raw}, clock())
	must(t, err)
	resume <- struct{}{}
	result := <-done
	if result.err != ErrConflict || result.csr != nil {
		t.Fatal("late result displaced import", result.err)
	}
	checkDenied(failed, abandoned, ErrConflict)
	checkDenied(late, ca(t, subject, lateKey, &root, 13), ErrConflict)
	refuse(late, ErrUncertain)
	refuse(fresh, ErrConflict)
	// Only the name differs. The same generation, ID and key can commit.
	fresh.SubjectDER, err = asn1.Marshal(pkix.Name{CommonName: "Independent issuer"}.ToRDNSequence())
	must(t, err)
	count := 0
	created, err := s.EnrollCSR(fresh, func() ([]byte, error) {
		count++
		return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: fresh.SubjectDER}, freshKey)
	})
	must(t, err)
	if count != 1 || !fresh.verifies(created) {
		t.Fatal("changing just the DN did not permit the fresh request")
	}
	must(t, s.run(false, func(tx transaction) error { return s.checkDNAuthority(tx, incoming.Generation) }))
	if state, err := s.IssuerState(incoming.Generation); err != nil || state != decision.Active {
		t.Fatal("imported issuer unavailable", state, err)
	}
	chain, err := s.LoadPath(path)
	must(t, err)
	if chain.KeyRef != incoming.KeyRef || len(chain.DER) != 2 || !bytes.Equal(chain.DER[1], winner.cert.Raw) {
		t.Fatal("winner changed")
	}
}

// Simulate incoherent records exclusively within a rolled-back transaction.
// The same unowned identity is a conflict only while its request is intact.
func checkInconsistentDNAuthority(t *testing.T, s *Store, e Enrollment, key *ecdsa.PrivateKey) {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: e.SubjectDER}, key)
	must(t, err)
	if !e.verifies(csr) {
		t.Fatal("invalid complete request fixture")
	}
	idx := s.config.index
	for _, scenario := range []string{"completed", "request-id", "generation", "key", "missing-request", "missing-pointer"} {
		var observed error
		err := s.run(true, func(tx transaction) error {
			id := e.Generation
			record := enrollmentRecord{Request: e}
			switch scenario {
			case "completed":
				record.CSR = csr
			case "request-id":
				record.Request.ID = uuid.New()
			case "generation":
				record.Request.Generation = uuid.New()
			case "key":
				record.Request.KeyRef = sha256.Sum256([]byte("other signing key"))
			case "missing-request":
				if err := write(tx, idx("awaiting-response", id[:]), uuid.New()); err != nil {
					return err
				}
			case "missing-pointer":
				g, err := read[generation](tx, idx("generation", id[:]))
				if err != nil {
					return err
				}
				id = uuid.New()
				if err := insert(tx, idx("generation", id[:]), g); err != nil {
					return err
				}
			}
			if err := write(tx, idx("enrollment", e.ID[:]), record); err != nil {
				return err
			}
			observed = s.checkDNAuthority(tx, id)
			return ErrInvalid // rollback even if the check unexpectedly succeeds
		})
		if err != ErrInvalid || observed != ErrStore {
			t.Fatal(scenario, "misclassified absent DN authority", err, observed)
		}
		t.Log("incoherent DN rejected", scenario)
	}
	if _, err := s.IssuerState(e.Generation); err != ErrConflict {
		t.Fatal("incoherent test records persisted", err)
	}
}
