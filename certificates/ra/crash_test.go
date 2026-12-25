// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// This code is reserved for a deliberate, abrupt exit without running any
// deferred close. A setup failure or a panic cannot count as an interruption.
const interruptionExit = 93

type interruption struct {
	Identity  string
	Hook      *config.RAWebhook
	Point     string
	Directory string
}

type recoveryProof struct {
	Identity string
	ID       string
	Digest   string
	Peer     string
	Key      config.RAPublicKey
	Serial   string
	Leaf     string
}

func (p recoveryProof) config(t *testing.T, dir string) *config.Config {
	t.Helper()
	cfg, err := config.LoadConfiguration("../ca/testdata/ca.json")
	require.NoError(t, err)
	cfg.AuthorityConfig.AuthorityID = p.Identity
	cfg.DB = interruptionSQL(t, dir)
	if cfg.DB == nil {
		cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "primary.db")}
	}
	cfg.RAOperations = &config.RAOperationsConfig{
		Origin:              "https://127.0.0.1",
		Witness:             filepath.Join(dir, "witness.db"),
		Provisioner:         "interruption",
		Key:                 p.Key,
		MaxOperations:       8,
		MaxConcurrent:       2,
		MaxTokenSeconds:     120,
		MaxClockSkewSeconds: 10,
		Grants: []config.RAGrant{{
			Peer:    p.Peer,
			Owner:   "tenant",
			Module:  "server",
			Actions: []string{"READ", "ISSUE", "REVOKE"},
		}},
	}
	require.NoError(t, cfg.Validate())
	return cfg
}

// Observe the real driver's conditional transaction at the boundary between
// the durable witness preparation, primary commit and witness confirmation.
type interruptionStore struct {
	nosql.DB
	point             string
	hit               bool
	afterReservation  func()
	beforeReservation func()
}

func (s *interruptionStore) UpdateWithClock(tx *database.Tx) error {
	var stage string
	for _, op := range tx.Operations {
		if op.Cmd == database.Set && bytes.Equal(op.Bucket, table) && bytes.HasPrefix(op.Key, []byte("ra1:o:")) {
			var r record
			if err := json.Unmarshal(op.Value, &r); err != nil {
				return err
			}
			stage = string(r.Phase)
			if r.Phase == complete {
				stage = r.Receipt.State
			}
		}
	}
	if stage == "" {
		return s.commit(tx)
	}
	if stage == string(reserved) && s.beforeReservation != nil {
		s.beforeReservation()
	}
	switch s.point {
	case "before-" + stage:
		os.Exit(interruptionExit)
	case "abort-" + stage:
		// A failing comparison after all writes forces a real transaction rollback.
		tx.Cmp(table, roleKey, nil)
		err := s.commit(tx)
		if errors.Is(err, database.ErrCompareFailed) {
			os.Exit(interruptionExit)
		}
		return err
	}
	if err := s.commit(tx); err != nil {
		return err
	}
	if stage == string(reserved) && s.afterReservation != nil {
		s.afterReservation()
	}
	switch s.point {
	case "after-" + stage:
		os.Exit(interruptionExit)
	case "lost-" + stage:
		s.hit = true
		return errors.New("injected loss of commit acknowledgement")
	}
	return nil
}

// Record only the hash of the signature produced by the native signer.
// Keeping each entry makes a second call observable across process death.
type interruptionSigner struct {
	crypto.Signer
	interruption
	cancel context.CancelFunc
	active bool
}

func (s *interruptionSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !s.active {
		return s.Signer.Sign(random, digest, opts)
	}
	switch s.Point {
	case "before-sign":
		os.Exit(interruptionExit)
	case "cancel-at-sign":
		// Engagement is already durable. Cancellation must not release the claim.
		s.cancel()
	}
	sig, err := s.Signer.Sign(random, digest, opts)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.Directory, "signatures"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	_, err = f.WriteString(Fingerprint(sig) + "\n")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	switch s.Point {
	case "after-sign":
		os.Exit(interruptionExit)
	case "signer-error":
		return nil, errors.New("signature acknowledgement unavailable")
	case "cancel-after-sign":
		s.cancel()
	}
	return sig, nil
}

func TestRAInterruption(t *testing.T) {
	if os.Getenv("BIGFOOT_RA_INTERRUPTION_CHILD") == "yes" {
		var cut interruption
		require.NoError(t, json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&cut))
		require.True(t, filepath.IsAbs(cut.Directory))
		entries, err := os.ReadDir(cut.Directory)
		require.NoError(t, err)
		require.Empty(t, entries)
		runInterruptedOperation(t, cut)
		t.Fatal("requested interruption was not reached")
	}
	for _, tc := range []struct {
		point      string
		state      string
		phase      phase
		signatures int
	}{
		{"before-reserved", "UNKNOWN", "", 0},
		{"expired-at-take", "UNKNOWN", "", 0},
		{"valid-after-lock", "ISSUED", complete, 1},
		{"retired-grant", "REJECTED", complete, 0},
		{"after-reserved", "PENDING", reserved, 0},
		{"before-engaged", "PENDING", reserved, 0},
		{"after-engaged", "PENDING", engaged, 0},
		{"before-sign", "PENDING", engaged, 0},
		{"after-sign", "PENDING", engaged, 1},
		{"signer-error", "PENDING", engaged, 1},
		{"before-ISSUED", "PENDING", engaged, 1},
		{"abort-ISSUED", "PENDING", engaged, 1},
		{"after-ISSUED", "ISSUED", complete, 1},
		{"lost-ISSUED", "ISSUED", complete, 1},
		{"cancel-before-engagement", "REJECTED", complete, 0},
		{"cancel-at-sign", "ISSUED", complete, 1},
		{"cancel-after-sign", "ISSUED", complete, 1},
		{"invalid-template", "REJECTED", complete, 0},
		{"closure-race", "ISSUED", complete, 1},
		{"prior-receipt-REVOKED", "UNKNOWN", "", 1},
		{"prior-attribution-REVOKED", "UNKNOWN", "", 1},
		{"before-REVOKED", "UNKNOWN", "", 1},
		{"abort-REVOKED", "UNKNOWN", "", 1},
		{"after-REVOKED", "REVOKED", complete, 1},
		{"lost-REVOKED", "REVOKED", complete, 1},
	} {
		t.Run(tc.point, func(t *testing.T) {
			cut := interruption{Point: tc.point, Directory: ratest.Directory(t)}
			input, err := json.Marshal(cut)
			require.NoError(t, err)
			bin, err := os.Executable()
			require.NoError(t, err)
			cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestRAInterruption$")
			cmd.Env = append(os.Environ(), "BIGFOOT_RA_INTERRUPTION_CHILD=yes",
				"GORACE=halt_on_error=1 exitcode=66 atexit_sleep_ms=0")
			cmd.Stdin = bytes.NewReader(input)
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != interruptionExit {
				t.Fatalf("did not reach %s: %v\n%s", tc.point, err, output)
			}
			if tc.point == "closure-race" {
				if _, err := os.Stat(filepath.Join(cut.Directory, "closure-won")); err == nil {
					tc.state, tc.signatures = "REJECTED", 0
				} else {
					require.ErrorIs(t, err, os.ErrNotExist)
				}
			}
			checkInterruption(t, cut, tc.state, tc.phase, tc.signatures)
		})
	}
}

func runInterruptedOperation(t *testing.T, cut interruption) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	initial, err := config.LoadConfiguration("../ca/testdata/ca.json")
	require.NoError(t, err)
	issuer, err := pemutil.ReadCertificate(initial.IntermediateCert)
	require.NoError(t, err)
	key, err := pemutil.Read(initial.IntermediateKey, pemutil.WithPassword([]byte(initial.Password)))
	require.NoError(t, err)
	signer := &interruptionSigner{Signer: key.(crypto.Signer), interruption: cut, cancel: cancel}
	peerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7021),
		Subject:      pkix.Name{CommonName: "RA peer"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &peerKey.PublicKey, signer.Signer)
	require.NoError(t, err)
	peer, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	proof := recoveryProof{
		Identity: uuid.NewString(),
		Peer:     Fingerprint(der),
		Key:      config.RAPublicKey{Type: "OKP", Curve: "Ed25519", ID: "verifier", Algorithm: "EdDSA", X: encoding.EncodeToString(public)},
	}
	if cut.Identity != "" {
		proof.Identity = cut.Identity
	}
	cfg := proof.config(t, cut.Directory)
	cfg.RAOperations.AuthorizationWebhook = cut.Hook
	if cut.Point == "valid-after-lock" {
		cfg.RAOperations.MaxClockSkewSeconds = 1
	}
	require.NoError(t, cfg.Validate())
	raw, err := db.New(cfg.DB)
	require.NoError(t, err)
	store := raw.(*db.DB)
	require.NoError(t, store.CreateTable(table))
	require.NoError(t, store.Set(table, roleKey, []byte("before")))
	require.NoError(t, Initialize(store, cfg, []byte("before"), []byte("active")))
	require.NoError(t, store.StoreCertificate(peer))
	auth, err := authority.New(cfg, authority.WithDatabase(store), authority.WithX509Signer(issuer, signer))
	require.NoError(t, err)
	service, err := New(auth, cfg)
	require.NoError(t, err)
	trace := &interruptionStore{DB: store.DB, point: cut.Point}
	store.DB = trace
	signer.active = true
	scope := Scope{Authority: proof.Identity, Owner: "tenant", Provisioner: cfg.RAOperations.Provisioner, Profile: "classic", Issuer: Fingerprint(issuer.Raw)}
	moduleKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	const dns = "module.example.test"
	requestDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
	}, moduleKey)
	require.NoError(t, err)
	issue := Request{Action: "ISSUE", Module: "server", CSR: encoding.EncodeToString(requestDER)}
	if cut.Point == "invalid-template" {
		service.verifier.Options = &provisioner.Options{X509: &provisioner.X509Options{Template: "{invalid"}}
	}
	submit := func(req Request) (*Receipt, int, error) {
		t.Helper()
		proof.ID = randomID()
		proof.Digest, err = scope.Digest(proof.ID, req)
		require.NoError(t, err)
		proof.Serial, proof.Leaf = req.Serial, req.Previous
		data, err := json.Marshal(proof)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(cut.Directory, "proof.json"), data, 0600))
		now := time.Now().Unix()
		path := SignPath
		claims := map[string]any{
			"iss": scope.Provisioner, "sub": dns, "iat": now - 1, "nbf": now - 1, "exp": now + 90,
			"jti": randomID(), "operationID": proof.ID, "owner": scope.Owner, "requestSHA256": proof.Digest,
		}
		if req.Action == "REVOKE" {
			path = RevokePath
			claims["sub"] = req.Serial
		} else {
			claims["sans"] = []string{dns}
			claims["cnf"] = map[string]string{"x5rt#S256": Fingerprint(requestDER)}
		}
		if cut.Point == "valid-after-lock" {
			trace.beforeReservation = func() {
				trace.hit = true
				blockUntilRelease(t, cfg.DB, time.Now().Add(1500*time.Millisecond))
			}
		}
		if cut.Point == "expired-at-take" {
			exp := time.Now().Unix() + 2
			claims["exp"] = exp
			trace.beforeReservation = func() {
				trace.hit = true
				blockUntilRelease(t, cfg.DB, time.Unix(exp, 0))
			}
		}
		claims["aud"] = []string{cfg.RAOperations.Origin + path}
		payload, err := json.Marshal(claims)
		require.NoError(t, err)
		headerBytes, err := json.Marshal(header{Algorithm: "EdDSA", Key: proof.Key.ID, Type: "JWT"})
		require.NoError(t, err)
		part := encoding.EncodeToString(headerBytes) + "." + encoding.EncodeToString(payload)
		token := part + "." + encoding.EncodeToString(ed25519.Sign(secret, []byte(part)))
		a, opts, err := service.authorize(ctx, token, path, req, scope.Owner, proof.ID, proof.Digest)
		if err != nil {
			t.Fatal("signed request refused before transaction")
		}
		if req.Action == "REVOKE" {
			// Strict revocation lookups accept only the native driver. Verify
			// the exact previous leaf with that driver before instrumenting the
			// transaction. The production revoke method checks it again by CAS.
			store.DB = trace.DB
			prev, err := service.previous(scope, req, nil)
			require.NoError(t, err)
			store.DB = trace
			rec := record{
				Receipt: Receipt{
					Version: 1, Revision: 1, State: "PENDING",
					ID: a.ID, Digest: a.Digest, Authority: scope.Authority,
					Owner: a.Owner, Module: req.Module, Provisioner: scope.Provisioner,
					Profile: scope.Profile, Issuer: scope.Issuer, Action: req.Action,
				},
				Phase: reserved, TokenHash: Fingerprint([]byte(a.Token)),
			}
			if strings.HasPrefix(cut.Point, "prior-") {
				// Lose one piece of ownership evidence after validation, keeping
				// the head, certificate, serial index and revocation state intact.
				bucket, key := table, operation(prev.id)
				if cut.Point == "prior-attribution-REVOKED" {
					bucket, key = attribution, []byte(req.Serial)
				}
				original, err := store.Get(bucket, key)
				require.NoError(t, err)
				require.NoError(t, store.Set(bucket, key, []byte("{}")))
				defer func() { require.NoError(t, store.Set(bucket, key, original)) }()
				trace.hit = true
			}
			return service.revoke(peer, prev, req, a, rec)
		}
		prepared, err := auth.PreparePreauthorizedSign()
		require.NoError(t, err)
		return service.submit(ctx, peer, prepared, scope, req, a, opts)
	}
	closure := make(chan error, 1)
	if cut.Point == "retired-grant" {
		trace.afterReservation = func() {
			service.cfg.Grants[0].Actions = []string{"READ"}
		}
	}
	if cut.Point == "cancel-before-engagement" {
		trace.afterReservation = cancel
	}
	if cut.Point == "closure-race" {
		trace.afterReservation = func() {
			trace.hit = true
			go func() {
				closure <- CloseReservation(store, cfg, proof.ID, scope.Owner, proof.Digest)
			}()
		}
	}
	result, status, err := submit(issue)
	if strings.HasSuffix(cut.Point, "-REVOKED") {
		require.NoError(t, err)
		require.Equal(t, 201, status)
		result, status, err = submit(Request{Action: "REVOKE", Module: "server", Previous: result.Leaf, Serial: result.Serial, Passive: true, Reason: 1})
	}
	switch cut.Point {
	case "prior-receipt-REVOKED", "prior-attribution-REVOKED":
		require.True(t, trace.hit)
		require.ErrorIs(t, err, errConflict)
		require.Nil(t, result)
	case "valid-after-lock":
		require.True(t, trace.hit)
		require.NoError(t, err)
		require.Equal(t, 201, status)
		require.Equal(t, proof.ID, result.ID)
	case "hook-allow":
		require.NoError(t, err)
		require.Equal(t, 201, status)
		require.Equal(t, proof.ID, result.ID)
	case "hook-deny", "hook-timeout", "hook-wrong-root", "hook-wrong-name":
		require.ErrorIs(t, err, errDenied)
		require.Nil(t, result)
	case "closure-race":
		require.True(t, trace.hit)
		closeErr := <-closure
		if closeErr == nil {
			require.Error(t, err)
			require.Nil(t, result)
			require.NoError(t, os.WriteFile(filepath.Join(cut.Directory, "closure-won"), nil, 0600))
		} else {
			require.True(t, errors.Is(closeErr, errDenied) || errors.Is(closeErr, errConflict))
			require.NoError(t, err)
			require.Equal(t, 201, status)
		}
	case "signer-error":
		require.ErrorIs(t, err, errUnavailable)
	case "expired-at-take":
		require.True(t, trace.hit)
		require.ErrorIs(t, err, errDenied)
	case "invalid-template", "cancel-before-engagement", "retired-grant":
		require.ErrorIs(t, err, errDenied)
	case "lost-ISSUED", "cancel-at-sign", "cancel-after-sign", "lost-REVOKED":
		require.NoError(t, err)
		require.Equal(t, proof.ID, result.ID)
		if cut.Point == "cancel-after-sign" || cut.Point == "cancel-at-sign" {
			require.ErrorIs(t, ctx.Err(), context.Canceled)
		} else {
			require.True(t, trace.hit)
		}
		if cut.Point == "lost-REVOKED" {
			require.Equal(t, 200, status)
		} else {
			require.Equal(t, 201, status)
		}
	default:
		t.Fatalf("no interruption, status %d, error %T", status, err)
	}
	os.Exit(interruptionExit)
}

func checkInterruption(t *testing.T, cut interruption, state string, wantPhase phase, count int) {
	t.Helper()
	var proof recoveryProof
	data, err := os.ReadFile(filepath.Join(cut.Directory, "proof.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &proof))
	cfg := proof.config(t, cut.Directory)
	trace, err := os.ReadFile(filepath.Join(cut.Directory, "signatures"))
	if count == 0 {
		require.ErrorIs(t, err, os.ErrNotExist)
	} else {
		require.NoError(t, err)
	}
	signatures := strings.Fields(string(trace))
	require.Len(t, signatures, count)

	store, err := db.OpenForRole(cfg.DB)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Shutdown()) })
	j := journal{store: store, cfg: cfg.RAOperations, identity: proof.Identity, role: []byte("active"), local: cfg.DB.Type == "bbolt"}
	observe := func() record {
		t.Helper()
		r, err := j.read(proof.ID)
		if state == "UNKNOWN" {
			require.ErrorIs(t, err, errUnknown)
			return record{}
		}
		require.NoError(t, err)
		require.Equal(t, proof.Digest, r.Receipt.Digest)
		require.Equal(t, state, r.Receipt.State)
		require.Equal(t, wantPhase, r.Phase)
		require.NoError(t, j.verifyEvidence(r))
		return r
	}
	// Read-only observation must not finish even an interrupted witness.
	snapshot := func() string {
		t.Helper()
		b, err := os.ReadFile(cfg.RAOperations.Witness)
		require.NoError(t, err)
		return Fingerprint(b)
	}
	before := snapshot()
	rec := observe()
	require.Equal(t, rec, observe())
	require.Equal(t, before, snapshot())
	require.NoError(t, j.audit())
	require.Equal(t, rec, observe())
	rows, err := store.List(certificates)
	require.NoError(t, err)
	// The administrative peer was stored separately before the operation.
	wantRows := 1
	if state == "ISSUED" || proof.Serial != "" {
		wantRows++
	}
	require.Len(t, rows, wantRows)
	if proof.Serial != "" {
		bad, err := store.IsClientCertificateRevoked(proof.Serial)
		require.NoError(t, err)
		require.Equal(t, state == "REVOKED", bad)
		der, err := store.GetBounded(certificates, []byte(proof.Serial), MaxReceipt)
		require.NoError(t, err)
		require.Equal(t, proof.Leaf, Fingerprint(der))
		if bad {
			require.Equal(t, proof.Leaf, rec.Receipt.Leaf)
			require.Equal(t, proof.Serial, rec.Receipt.Serial)
		}
	}
	if state == "UNKNOWN" {
		return
	}
	if state == "ISSUED" {
		require.GreaterOrEqual(t, len(rec.Receipt.Chain), 2)
		der, err := encoding.DecodeString(rec.Receipt.Chain[0])
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		issuer, err := pemutil.ReadCertificate(cfg.IntermediateCert)
		require.NoError(t, err)
		require.NoError(t, cert.CheckSignatureFrom(issuer))
		require.Equal(t, encoding.EncodeToString(issuer.Raw), rec.Receipt.Chain[1])
		require.Equal(t, signatures[0], Fingerprint(cert.Signature))
		require.Equal(t, rec.Receipt.Serial, cert.SerialNumber.String())
	}
	if state == "PENDING" || state == "REJECTED" {
		_, err := store.GetBounded(table, owner(rec.Reservation), 128)
		require.True(t, database.IsErrNotFound(err))
		_, err = store.GetBounded(certificates, []byte(rec.Reservation), MaxReceipt)
		require.True(t, database.IsErrNotFound(err))
	}
	// Reopening never creates a second reservation or releases a second claim.
	require.ErrorIs(t, j.move(nil, rec, func(*database.Tx) error {
		t.Fatal("duplicate reservation reached the primary transaction")
		return nil
	}), errConflict)
	err = CloseReservation(store, cfg, proof.ID, rec.Receipt.Owner, proof.Digest)
	if wantPhase == reserved {
		require.NoError(t, err)
		rejected, err := j.read(proof.ID)
		require.NoError(t, err)
		require.Equal(t, "REJECTED", rejected.Receipt.State)
		require.Equal(t, 2, rejected.Receipt.Revision)
		claim := rec
		claim.Phase = engaged
		claim.Receipt.Revision++
		require.ErrorIs(t, j.move(&rec, claim, func(*database.Tx) error {
			t.Fatal("stale claim survived reservation closure")
			return nil
		}), errConflict)
	} else {
		require.ErrorIs(t, err, errDenied)
		require.Equal(t, rec, observe())
	}
	require.NoError(t, j.audit())
}
