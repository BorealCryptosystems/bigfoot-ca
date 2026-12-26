// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"testing"
	"time"
)

func TestObserverReceiptBinding(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key := func() ed25519.PrivateKey {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return priv
	}
	rootKey, issuerKey, leafKey := key(), key(), key()
	create := func(serial int64, name string, subject, signer ed25519.PrivateKey, issuer *x509.Certificate, isCA bool, organization ...string) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name, Organization: organization},
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  isCA,
		}
		if isCA {
			tmpl.KeyUsage |= x509.KeyUsageCertSign
		} else {
			tmpl.DNSNames = []string{name}
		}
		if issuer == nil {
			issuer = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, subject.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	root := create(1, "test root", rootKey, rootKey, nil, true)
	issuer := create(2, "test issuer", issuerKey, rootKey, root, true)
	leaf := create(3, "service.test", leafKey, issuerKey, issuer, false)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  leaf.Subject,
		DNSNames: leaf.DNSNames,
	}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	scope := Scope{
		Authority:   "test-authority",
		Owner:       "tenant",
		Provisioner: "reader",
		Profile:     "classic",
		Issuer:      Fingerprint(issuer.Raw),
	}
	id := Fingerprint([]byte(rand.Text()))
	request := Request{
		Action: "ISSUE",
		Module: "module",
		CSR:    encoding.EncodeToString(csr),
	}
	digest, err := scope.Digest(id, request)
	if err != nil {
		t.Fatal(err)
	}
	observer := Observer{Root: root}
	issued := Receipt{
		Version:     1,
		Revision:    3,
		State:       "ISSUED",
		ID:          id,
		Digest:      digest,
		Authority:   scope.Authority,
		Owner:       scope.Owner,
		Provisioner: scope.Provisioner,
		Profile:     scope.Profile,
		Issuer:      scope.Issuer,
		Module:      request.Module,
		Action:      request.Action,
		CSR:         Fingerprint(csr),
		Serial:      leaf.SerialNumber.String(),
		Leaf:        Fingerprint(leaf.Raw),
		Chain:       []string{encoding.EncodeToString(leaf.Raw), encoding.EncodeToString(issuer.Raw)},
		At:          now.Format(time.RFC3339),
	}
	verify := func(r, prior *Receipt) error { return observer.VerifyReceipt(scope, id, request, r, prior) }
	if err := verify(&issued, nil); err != nil {
		t.Fatal(err)
	}
	otherName := create(3, "other.test", leafKey, issuerKey, issuer, false)
	otherKey := create(3, "service.test", key(), issuerKey, issuer, false)
	replace := func(leaf *x509.Certificate) func(*Receipt) {
		return func(r *Receipt) {
			r.Chain[0] = encoding.EncodeToString(leaf.Raw)
			r.Leaf = Fingerprint(leaf.Raw)
		}
	}
	for name, change := range map[string]func(*Receipt){
		"id":          func(r *Receipt) { r.ID = r.Digest },
		"digest":      func(r *Receipt) { r.Digest = r.ID },
		"authority":   func(r *Receipt) { r.Authority += "2" },
		"owner":       func(r *Receipt) { r.Owner += "2" },
		"module":      func(r *Receipt) { r.Module += "2" },
		"provisioner": func(r *Receipt) { r.Provisioner += "2" },
		"issuer":      func(r *Receipt) { r.Issuer = Fingerprint(root.Raw) },
		"profile":     func(r *Receipt) { r.Profile = "other" },
		"leaf":        func(r *Receipt) { r.Leaf = r.CSR },
		"serial":      func(r *Receipt) { r.Serial = "4" },
		"csr":         func(r *Receipt) { r.CSR = r.Leaf },
		"revision":    func(r *Receipt) { r.Revision-- },
		"action":      func(r *Receipt) { r.Action = "REKEY" },
		"identity":    replace(otherName),
		"key":         replace(otherKey),
		"order":       func(r *Receipt) { slices.Reverse(r.Chain) },
		"duplicate":   func(r *Receipt) { r.Chain = append(r.Chain, r.Chain[1]) },
		"trailing":    func(r *Receipt) { r.Chain[1] += "=" },
		"mixed_state": func(r *Receipt) { r.Rejection = "NOT_SIGNED" },
		"unknown":     func(r *Receipt) { r.State = "UNKNOWN" },
	} {
		t.Run(name, func(t *testing.T) {
			altered := issued
			altered.Chain = slices.Clone(issued.Chain)
			change(&altered)
			if verify(&altered, nil) == nil {
				t.Fatal("altered receipt accepted")
			}
			if verify(&issued, nil) != nil {
				t.Fatal("original receipt mutated")
			}
		})
	}
	// A profile may enrich the subject. The expected name must be
	// constructed independently from that profile and the local request.
	templated := issued
	templated.Chain = slices.Clone(issued.Chain)
	replace(create(3, "service.test", leafKey, issuerKey, issuer, false, "Test Org"))(&templated)
	if verify(&templated, nil) == nil {
		t.Fatal("unexpected template accepted")
	}
	expected := pkix.Name{CommonName: "service.test", Organization: []string{"Test Org"}}
	observer.ExpectedSubjectDER, err = asn1.Marshal(expected.ToRDNSequence())
	if err != nil || verify(&templated, nil) != nil {
		t.Fatal("configured template rejected")
	}
	if verify(&issued, nil) == nil {
		t.Fatal("missing template fields accepted")
	}
	observer.ExpectedSubjectDER = nil
	other := key()
	wrong := Observer{Root: create(4, "test root", other, other, nil, true)}
	if wrong.VerifyReceipt(scope, id, request, &issued, nil) == nil {
		t.Fatal("untrusted issuance accepted")
	}

	pending := issued
	pending.State = "PENDING"
	pending.Revision = 1
	pending.Leaf, pending.At, pending.Serial, pending.Chain = "", "", "", nil
	rejected := pending
	rejected.State = "REJECTED"
	rejected.Revision = 2
	rejected.At = issued.At
	rejected.Rejection = "NOT_SIGNED"
	if verify(&pending, nil) != nil || verify(&rejected, &pending) != nil || verify(&issued, &pending) != nil {
		t.Fatal("valid transition rejected")
	}
	engaged := pending
	engaged.Revision = 2
	if verify(&rejected, &engaged) == nil || verify(&pending, &issued) == nil || verify(&issued, &rejected) == nil {
		t.Fatal("regression or terminal change accepted")
	}
	closed := rejected
	closed.Revision = 3
	if verify(&closed, &engaged) != nil || verify(&engaged, &closed) == nil {
		t.Fatal("invalid handling of sealed engagement")
	}
	request = Request{Action: "REVOKE", Module: issued.Module, Serial: issued.Serial, Previous: issued.Leaf, Reason: 1, Passive: true}
	id = Fingerprint([]byte(rand.Text()))
	digest, err = scope.Digest(id, request)
	if err != nil {
		t.Fatal(err)
	}
	revoked := issued
	revoked.ID, revoked.Digest = id, digest
	revoked.Action, revoked.State, revoked.Revision = "REVOKE", "REVOKED", 1
	revoked.CSR, revoked.Chain, revoked.Reason = "", nil, request.Reason
	revoked.CRL = &Publication{State: "DISABLED", Observed: issued.At}
	if verify(&revoked, nil) != nil {
		t.Fatal("disabled publication rejected")
	}
	for _, reason := range []string{"NOT_APPLIED", "DECISION_CONFLICT"} {
		refused := revoked
		refused.State, refused.Revision, refused.Rejection, refused.CRL = "REJECTED", 2, reason, nil
		if verify(&refused, nil) != nil || verify(&revoked, &refused) == nil {
			t.Fatal("invalid rejection transition")
		}
		for _, change := range []func(*Receipt){
			func(r *Receipt) { r.CRL = revoked.CRL },
			func(r *Receipt) { r.Reason++ },
			func(r *Receipt) { r.Serial = "7" },
			func(r *Receipt) { r.Leaf = issued.Issuer },
			func(r *Receipt) { r.Rejection = "NOT_SIGNED" },
			func(r *Receipt) { r.Revision++ },
		} {
			bad := refused
			change(&bad)
			if verify(&bad, nil) == nil {
				t.Fatal("unbound revocation rejection")
			}
		}
	}
	listed := revoked
	listed.CRL = &Publication{
		State:      "LISTED",
		Number:     "2",
		Observed:   issued.At,
		Digest:     Fingerprint([]byte(rand.Text())),
		ThisUpdate: issued.At,
		NextUpdate: now.Add(time.Hour).Format(time.RFC3339),
	}
	if verify(&listed, &revoked) != nil {
		t.Fatal("new CRL observation rejected")
	}
	listed.CRL.Observed = listed.CRL.NextUpdate
	if verify(&listed, &revoked) == nil {
		t.Fatal("stale CRL credited")
	}
	listed.CRL.State = "STALE"
	if verify(&listed, &revoked) != nil {
		t.Fatal("stale status rejected")
	}
	listed.Reason++
	if verify(&listed, nil) == nil {
		t.Fatal("wrong reason accepted")
	}

	// Invalid configurations must fail before network I/O.
	observer.Credential = tls.Certificate{Certificate: [][]byte{leaf.Raw, issuer.Raw}, PrivateKey: leafKey}
	for _, origin := range []string{"http://localhost", "https://user@localhost", "https://localhost/extra", "https://localhost?query", "https://localhost#fragment"} {
		observer.Origin = origin
		if _, err := observer.Observe(t.Context(), scope, id, request, nil); err == nil {
			t.Fatal("invalid origin accepted")
		}
	}
}
