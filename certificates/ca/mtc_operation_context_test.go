// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestMTCMutationContext(t *testing.T) {
	var client *ACMEClient
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for operation, err := range map[string]error{
		"issue":     client.FinalizeMTCOrderContext(ctx, "", nil),
		"lifecycle": client.FinalizeMTCLifecycleOrderContext(ctx, "", "", "", nil, nil, nil, nil, 0, 0),
		"lifetime":  client.FinalizeMTCLifecycleOrderWithLifetimeContext(ctx, "", "", "", nil, nil, nil, nil, 0, 0, 0),
		"revoke":    client.RevokeMTCCertificateContext(ctx, nil, nil),
	} {
		var uncertain *ACMEMutationOutcomeUncertainError
		if !errors.Is(err, context.Canceled) || errors.As(err, &uncertain) {
			t.Errorf("%s: expected cancellation before any mutation", operation)
		}
	}
}

type mtcNonceGate struct {
	reached chan struct{}
	release chan struct{}
}

// Hold just one nonce request on the real ACME service. No signed mutation
// may be sent when the caller cancels while waiting for the nonce.
func (p *mtcCLIProbe) cancelBeforePOST(t *testing.T, c *ACMEClient, der []byte) {
	t.Helper()
	gate := &mtcNonceGate{reached: make(chan struct{}), release: make(chan struct{})}
	defer close(gate.release)
	p.mu.Lock()
	p.gate = gate
	p.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		reason := 1
		result <- c.RevokeMTCCertificateContext(ctx, der, &reason)
	}()
	// Match the fixture's ten-second service readiness supervisor.
	deadline := time.After(10 * time.Second)
	select {
	case <-gate.reached:
		cancel()
	case <-result:
		t.Fatal("revocation returned without a nonce request")
	case <-deadline:
		t.Fatal("missing nonce request")
	}
	select {
	case err := <-result:
		var uncertain *ACMEMutationOutcomeUncertainError
		if !errors.Is(err, context.Canceled) || errors.As(err, &uncertain) {
			t.Fatal("wrong outcome before signed POST")
		}
	case <-deadline:
		t.Fatal("cancellation did not interrupt the nonce request")
	}
	p.check(t)
}

func (p *mtcCLIProbe) interruptNextResponse(suffix string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.drop = suffix
}

// The live handler commits the operation and writes its complete reply.
// Discard that reply before any response headers reach the remote process.
func (p *mtcCLIProbe) loseResponse(t *testing.T, handler http.Handler, r *http.Request) {
	sink := httptest.NewRecorder()
	handler.ServeHTTP(sink, r)
	if sink.Code != http.StatusOK {
		t.Errorf("did not obtain the successful response to discard, status=%d", sink.Code)
	}
	p.mu.Lock()
	p.lost++
	p.mu.Unlock()
	panic(http.ErrAbortHandler)
}

func exerciseOfflineMTC(t *testing.T, cli mtcCLIInvocation, instance *CA, trust certificate.Trust, pair mtcRevocationPair) {
	t.Helper()
	journal := instance.mtc.runtime.Journal
	number := pair.subtree.LandmarkNumber()
	previous, current, err := journal.LandmarkPair(number)
	if err != nil {
		t.Fatal(err)
	}
	left, right, err := merkle.Cover(previous.Size, current.Size)
	if err != nil {
		t.Fatal(err)
	}
	lm := certificate.GenericLandmark{
		Number:       number,
		PreviousSize: previous.Size,
		Size:         current.Size,
		ExpiresAt:    pair.subtree.ExpiresAt().Unix(),
	}
	for _, i := range []merkle.Interval{left, right} {
		if i.Start == i.End {
			continue
		}
		sum, err := journal.RangeHash(i.Start, i.End)
		if err != nil {
			t.Fatal(err)
		}
		lm.Subtrees = append(lm.Subtrees, certificate.GenericTrustedSubtree{
			Start: i.Start,
			End:   i.End,
			Hash:  sum[:],
		})
	}
	now := time.Now().UTC()
	doc := transport.GenericTrustPolicyV1{
		FormatVersion: 1,
		PolicyVersion: 1,
		AuthorityID:   "test.example",
		ExpiresAt:     now.Add(time.Hour).Unix(),
		Distribution:  "policy",
		Landmarks:     []certificate.GenericLandmark{lm},
		CAID:          trust.CAID,
		LogNumber:     trust.LogNumber,
		Mode:          certificate.TrustDirectKey,
		CAPublic:      trust.CAPublic.Bytes(),
		Cosigners: []transport.GenericPolicyCosigner{
			{ID: trust.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: trust.CAPublic.Bytes(), Required: true},
			{ID: trust.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: trust.MirrorPublic.Bytes(), Required: true},
		},
		MinimumValid: 2,
		Revocation:   "not-required",
		Purpose:      trust.Purpose,
		DNSName:      trust.DNSName,
		Limits:       trust.Limits,
	}
	policy, _, err := transport.EncodeGenericTrustPolicyV1(doc, now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	policyFile := cli.file(t, "offline-policy.json", policy)
	state, anchor := filepath.Join(cli.dir, "offline.db"), filepath.Join(cli.dir, "offline-anchor.db")
	digest := sha256.Sum256(policy)
	cli.execute(t, "", "bootstrap-mtc-trust", policyFile, state, anchor, "--local-landmarks", "--policy-version", "1", "--policy-sha256", hex.EncodeToString(digest[:]))
	verify := func(want, leaf, policy string) {
		t.Helper()
		t.Logf("offline verification input=%s policy=%s", filepath.Base(leaf), filepath.Base(policy))
		cli.execute(t, want, "verify-mtc", leaf, "--representation", "landmark-relative", "--trust-policy", policy, "--trust-state-config", state, "--trust-state-anchor", anchor)
	}
	der := cli.file(t, "verified-relative.der", pair.relative.Raw)
	verify("", der, policyFile)
	bundle := func(n uint64) []byte {
		t.Helper()
		props, err := transport.LandmarkPropertiesPEM(trust.CAID, trust.LogNumber, n)
		if err != nil {
			t.Fatal(err)
		}
		return append(props, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.relative.Raw})...)
	}
	verify("", cli.file(t, "verified-relative.pem", bundle(number)), policyFile)
	verify("failure", cli.file(t, "wrong-landmark.pem", bundle(number+1)), policyFile)
	// Signed proofs may be validated against an independently trusted
	// landmark. Their signatures cannot replace a mismatched subtree.
	signed := cli.file(t, "signed-proof.der", pair.standalone.Raw)
	verify("", signed, policyFile)
	verify("failure", cli.file(t, "malformed.pem", append([]byte("-----BEGIN CERTIFICATE PROPERTIES-----\n!\n-----END CERTIFICATE PROPERTIES-----\n"), bundle(number)...)), policyFile)
	standalone, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	cli.execute(t, "failure", "verify-mtc", der, "--trust-policy", cli.file(t, "standalone-policy.json", standalone))
	doc.PolicyVersion++
	unpinned, _, err := transport.EncodeGenericTrustPolicyV1(doc, now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	verify("failure", der, cli.file(t, "unpinned-policy.json", unpinned))
	cli.execute(t, "failure", "verify-mtc", der, "--representation", "landmark-relative", "--trust-policy", policyFile)
	verify("", der, policyFile)
	for i := range doc.Landmarks[0].Subtrees {
		doc.Landmarks[0].Subtrees[i].Hash[0] ^= 1
	}
	doc.PolicyVersion = 1
	altered, _, err := transport.EncodeGenericTrustPolicyV1(doc, now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	alteredPolicy := cli.file(t, "incorrect-subtree.json", altered)
	state, anchor = filepath.Join(cli.dir, "incorrect.db"), filepath.Join(cli.dir, "incorrect-anchor.db")
	digest = sha256.Sum256(altered)
	cli.execute(t, "", "bootstrap-mtc-trust", alteredPolicy, state, anchor, "--local-landmarks", "--policy-version", "1", "--policy-sha256", hex.EncodeToString(digest[:]))
	verify("failure", der, alteredPolicy)
	verify("failure", signed, alteredPolicy)
}
