// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authpolicy "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

type mtcGuardReader struct{ store *guard.Store }

func (r mtcGuardReader) Reserve(_ context.Context, id [32]byte,
	value checkpoint.Candidate, proof []merkle.Hash,
) (guard.Reservation, error) {
	return r.store.Reserve(id, value, proof)
}

func (r mtcGuardReader) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return r.store.Lookup(id)
}

func (r mtcGuardReader) Latest(context.Context) (guard.Reservation, bool, error) {
	return r.store.Latest()
}

func (r mtcGuardReader) Confirm(_ context.Context, id [32]byte) error {
	return r.store.Confirm(id)
}

type mtcMirrorReader struct{ replica *mirror.Replica }

func (r mtcMirrorReader) State(context.Context) (checkpoint.State, error) {
	return r.replica.State()
}

func (r mtcMirrorReader) Apply(_ context.Context, value checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash,
	signature cosign.Signature,
) (cosign.Signature, error) {
	return r.replica.Apply(value, records, proof, signature)
}

func (r mtcMirrorReader) LatestSignature(context.Context) (checkpoint.State, cosign.Signature, bool, error) {
	return r.replica.LatestSignature()
}

func (r mtcMirrorReader) SignSubtree(_ context.Context, state checkpoint.State,
	signature cosign.Signature, start, end uint64, hash merkle.Hash,
	proof []merkle.Hash,
) (cosign.Signature, error) {
	return r.replica.SignSubtree(state, signature, start, end, hash, proof)
}

func TestSubmitMTCRequiresRealProvisionerAuthorization(t *testing.T) {
	store, err := db.New(&db.Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "auth.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Shutdown()
	a := testAuthority(t, WithDatabase(store))
	a.mtcRole = true
	t.Cleanup(a.CloseForReload)
	a.config.CRL = &config.CRLConfig{
		Enabled:       true,
		CacheDuration: &provisioner.Duration{Duration: time.Hour},
	}
	dir := t.TempDir()
	caID := []byte{1}
	mirrorID := []byte{2}
	origin, err := certificate.LogOrigin(caID, 1)
	if err != nil {
		t.Fatal(err)
	}
	caName, err := certificate.Name(caID)
	if err != nil {
		t.Fatal(err)
	}
	mirrorName, err := certificate.Name(mirrorID)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner(mirrorName, mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := ledger.Open(filepath.Join(dir, "log.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	view, err := cosign.OpenView(filepath.Join(dir, "view.db"), origin,
		caSigner, mtcGuardReader{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	engineTrust := certificate.Trust{
		Mode:         certificate.TrustDirectKey,
		CAID:         caID,
		MirrorID:     mirrorID,
		LogNumber:    1,
		CAPublic:     caSigner.Public(),
		MirrorPublic: mirrorSigner.Public(),
		Revocation:   certificate.RevocationByPolicyNotRequired,
		MaxCRLBytes:  1 << 20, MaxCRLEntries: 100,
		Limits: certificate.Limits{
			MaxCSRBytes:         256 << 10,
			MaxCertificateBytes: 256 << 10,
			MaxProofBytes:       64 << 10,
			MaxCosignatures:     4,
			MaxExtensions:       8,
			MaxExtensionBytes:   4096,
			MaxASN1Depth:        32,
			MaxASN1Elements:     10000,
		},
	}
	engine, err := issuer.New(journal, view, mtcMirrorReader{replica},
		engineTrust)
	if err != nil {
		t.Fatal(err)
	}
	_, subjectKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{"test.smallstep.com"}}, subjectKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	var idempotencyKey [32]byte
	idempotencyKey[0] = 1
	oversized := *csr
	oversized.Raw = make([]byte, engine.MaxCSRBytes()+1)
	if _, _, err := a.SubmitMTCWithContext(context.Background(), engine,
		"unused", idempotencyKey, &oversized, provisioner.SignOptions{}); err == nil {
		t.Fatal("oversized CSR reached signature verification")
	}
	badSignature := *csr
	badSignature.Signature = bytes.Clone(csr.Signature)
	badSignature.Signature[0] ^= 1
	if _, _, err := a.SubmitMTCWithContext(context.Background(), engine,
		"unused", idempotencyKey, &badSignature,
		provisioner.SignOptions{}); err == nil {
		t.Fatal("invalid CSR signature accepted")
	}
	if _, _, err := a.SubmitMTCWithContext(context.Background(), engine,
		"invalid-token", idempotencyKey, csr, provisioner.SignOptions{}); err == nil {
		t.Fatal("invalid OTT accepted")
	}
	state, err := journal.State()
	if err != nil || state.Size != 0 {
		t.Fatalf("unauthorized append: %d, %v", state.Size, err)
	}
	jwk, err := jose.ReadKey("testdata/secrets/step_cli_key_priv.jwk",
		jose.WithPassword([]byte("pass")))
	if err != nil {
		t.Fatal(err)
	}
	denyingPolicy, err := authpolicy.New(&authpolicy.Options{
		X509: &authpolicy.X509PolicyOptions{
			AllowedNames: &authpolicy.X509NameOptions{
				DNSDomains: []string{"other.example"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	originalPolicy := a.policyEngine
	a.policyEngine = denyingPolicy
	deniedOTT, err := generateToken("test.smallstep.com", "step-cli",
		"https://example.com/sign", []string{"test.smallstep.com"},
		time.Now().UTC(), jwk)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.SubmitMTCWithContext(context.Background(), engine,
		deniedOTT, idempotencyKey, csr, provisioner.SignOptions{}); err == nil {
		t.Fatal("authority name policy allowed MTC append")
	}
	a.policyEngine = originalPolicy
	state, err = journal.State()
	if err != nil || state.Size != 0 {
		t.Fatalf("policy refusal changed journal: %d, %v", state.Size, err)
	}
	ott, err := generateToken("test.smallstep.com", "step-cli",
		"https://example.com/sign", []string{"test.smallstep.com"},
		time.Now().UTC(), jwk)
	if err != nil {
		t.Fatal(err)
	}
	id, index, err := a.SubmitMTCWithContext(context.Background(), engine,
		ott, idempotencyKey, csr, provisioner.SignOptions{})
	if err != nil || id == [32]byte{} || index != 0 {
		t.Fatalf("authorized MTC submit: id=%x index=%d err=%v", id, index, err)
	}
	state, err = journal.State()
	if err != nil || state.Size != 1 {
		t.Fatalf("authorized entry missing: %d, %v", state.Size, err)
	}
	retryOTT, err := generateToken("test.smallstep.com", "step-cli",
		"https://example.com/sign", []string{"test.smallstep.com"},
		time.Now().UTC(), jwk)
	if err != nil {
		t.Fatal(err)
	}
	retryID, retryIndex, err := a.SubmitMTCWithContext(context.Background(),
		engine, retryOTT, idempotencyKey, csr, provisioner.SignOptions{})
	if err != nil || retryID != id || retryIndex != index {
		t.Fatalf("authorized retry changed issuance: %x, %d, %v",
			retryID, retryIndex, err)
	}
	state, err = journal.State()
	if err != nil || state.Size != 1 {
		t.Fatalf("authorized retry appended a second entry: %d, %v",
			state.Size, err)
	}
	checkpointWorker, err := worker.New(journal, view,
		mtcGuardReader{guardStore}, mtcMirrorReader{replica},
		caSigner.Public(), mirrorSigner.Public(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if progressed, err := checkpointWorker.Step(context.Background()); err != nil || !progressed {
		t.Fatalf("publish authorized entry: %v, %v", progressed, err)
	}
	firstDER, err := engine.Complete(context.Background(), id, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	firstCert, err := x509.ParseCertificate(firstDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetCertificate(firstCert.SerialNumber.String()); err == nil {
		t.Fatal("certificate entered AuthDB before authority completion")
	}
	// This is the exact durable boundary after ledger completion and before
	// AuthDB registration. Reopen the log as after an interrupted operation.
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err = ledger.Open(filepath.Join(dir, "log.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	engine, err = issuer.New(journal, view, mtcMirrorReader{replica},
		engineTrust)
	if err != nil {
		t.Fatal(err)
	}
	der, err := a.CompleteMTCWithContext(context.Background(), engine,
		id, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(der, firstDER) {
		t.Fatal("completion after restart changed the durable DER")
	}
	withoutStore := testAuthority(t)
	defer withoutStore.CloseForReload()
	if _, err := withoutStore.CompleteMTCWithContext(context.Background(),
		engine, id, time.Now().UTC()); err == nil {
		t.Fatal("MTC completion succeeded without certificate storage")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := store.GetCertificate(cert.SerialNumber.String())
	if err != nil || registered == nil || !bytes.Equal(registered.Raw, der) {
		t.Fatalf("exact DER absent from AuthDB: %v", err)
	}
	issuerName, err := certificate.IssuerName(caID)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := asn1.Marshal(struct {
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Min       *big.Int
		Max       *big.Int
	}{
		Algorithm: struct{ OID asn1.ObjectIdentifier }{
			OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
		},
		Min: new(big.Int).SetUint64(1 << 48),
		Max: new(big.Int).SetUint64(1<<48 + 100),
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(100), RawSubject: issuerName,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: caID,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38},
			Critical: true, Value: capability,
		}},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate,
		caTemplate, caSigner.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongCA, err := x509.CreateCertificate(rand.Reader, caTemplate,
		caTemplate, mirrorSigner.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.GenerateMTCCRL(context.Background(), engine, wrongCA, now); err == nil {
		t.Fatal("CRL signed for an unbound CA certificate")
	}
	if err := a.GenerateMTCCRL(context.Background(), engine, caDER, now); err != nil {
		t.Fatal(err)
	}
	initialCRL, err := a.GetCertificateRevocationList()
	if err != nil {
		t.Fatal(err)
	}
	validation := certificate.Trust{
		Mode: certificate.TrustDirectKey,
		CAID: caID, MirrorID: mirrorID, LogNumber: 1,
		CAPublic: caSigner.Public(), MirrorPublic: mirrorSigner.Public(),
		Now: now, Purpose: x509.ExtKeyUsageAny,
		Revocation: certificate.RevocationCRLRequired,
		CRLDER:     initialCRL.Data, MaxCRLBytes: 1 << 20,
		MaxCRLEntries: 100, Limits: certificate.DefaultLimits(),
	}
	if _, err := certificate.VerifyStandalone(der, validation); err != nil {
		t.Fatalf("unrevoked MTC certificate rejected: %v", err)
	}
	if prior, provider, err := a.CheckMTCExistingCertificateForLifecycle(
		context.Background(), der, validation); err != nil || prior == nil ||
		provider == nil {
		t.Fatalf("valid MTC lifecycle input rejected: %v", err)
	}
	revokeOTT, err := generateToken(cert.SerialNumber.String(), "step-cli",
		"https://example.com/revoke", nil, time.Now().UTC(), jwk)
	if err != nil {
		t.Fatal(err)
	}
	revokeContext := provisioner.NewContextWithMethod(context.Background(),
		provisioner.RevokeMethod)
	a.config.CRL.GenerateOnRevoke = true
	revokeOptions := &RevokeOptions{
		Serial: cert.SerialNumber.String(), Crt: cert, OTT: revokeOTT,
	}
	if err := a.RevokeMTC(revokeContext, revokeOptions, engine, nil); err == nil {
		t.Fatal("MTC revocation accepted without its CRL issuer certificate")
	}
	if revoked, err := a.IsRevoked(cert.SerialNumber.String()); err != nil || revoked {
		t.Fatalf("rejected MTC revocation changed state: %v, %v", revoked, err)
	}
	if err := a.RevokeMTC(revokeContext, revokeOptions, engine, wrongCA); err == nil {
		t.Fatal("MTC revocation accepted an unbound CA certificate")
	}
	if revoked, err := a.IsRevoked(cert.SerialNumber.String()); err != nil || revoked {
		t.Fatalf("unbound CA certificate changed revocation state: %v, %v", revoked, err)
	}
	if err := a.RevokeMTC(revokeContext, revokeOptions, engine, caDER); err != nil {
		t.Fatal(err)
	}
	if revoked, err := a.IsRevoked(cert.SerialNumber.String()); err != nil || !revoked {
		t.Fatalf("individual MTC revocation missing: %v, %v", revoked, err)
	}
	revokedCRL, err := a.GetCertificateRevocationList()
	if err != nil {
		t.Fatal(err)
	}
	validation.CRLDER = revokedCRL.Data
	if _, err := certificate.VerifyStandalone(der, validation); err == nil {
		t.Fatal("individually revoked MTC certificate accepted")
	}
	if _, _, err := a.CheckMTCExistingCertificateForLifecycle(
		context.Background(), der, validation); err == nil {
		t.Fatal("revoked MTC lifecycle input accepted")
	}
	type submission struct {
		id    [32]byte
		index uint64
		err   error
	}
	runConcurrent := func(keys [][32]byte) []submission {
		t.Helper()
		tokens := make([]string, len(keys))
		requests := make([]*x509.CertificateRequest, len(keys))
		for i := range keys {
			requests[i], err = x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}
			tokens[i], err = generateToken("test.smallstep.com", "step-cli",
				"https://example.com/sign", []string{"test.smallstep.com"},
				time.Now().UTC(), jwk)
			if err != nil {
				t.Fatal(err)
			}
		}
		out := make([]submission, len(keys))
		var group sync.WaitGroup
		for i := range keys {
			group.Add(1)
			go func(position int) {
				defer group.Done()
				out[position].id, out[position].index, out[position].err =
					a.SubmitMTCWithContext(context.Background(), engine,
						tokens[position], keys[position], requests[position],
						provisioner.SignOptions{})
			}(i)
		}
		group.Wait()
		return out
	}
	for _, result := range runConcurrent([][32]byte{
		idempotencyKey, idempotencyKey, idempotencyKey, idempotencyKey,
	}) {
		if result.err != nil || result.id != id || result.index != index {
			t.Fatalf("concurrent same-request retry: %+v", result)
		}
	}
	var distinct [3][32]byte
	for i := range distinct {
		distinct[i][0] = byte(i + 2)
	}
	seen := make(map[uint64]bool)
	for _, result := range runConcurrent(distinct[:]) {
		if result.err != nil || result.id == id || result.index < 1 ||
			result.index > 3 || seen[result.index] {
			t.Fatalf("concurrent distinct request: %+v", result)
		}
		seen[result.index] = true
	}
	state, err = journal.State()
	if err != nil || state.Size != 4 || len(seen) != 3 {
		t.Fatalf("concurrent submissions changed log unexpectedly: %d, %v",
			state.Size, err)
	}
	otherName, err := asn1.Marshal(pkix.Name{
		CommonName: "unrelated-classic-ca",
	}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherIssuer := &x509.Certificate{
		RawSubject: otherName, SubjectKeyId: []byte{9},
		KeyUsage:              x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	otherCRL, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number: big.NewInt(100), ThisUpdate: now,
			NextUpdate: now.Add(time.Hour),
		}, otherIssuer, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	crlStore := store.(db.CertificateRevocationListDB)
	if err := crlStore.StoreCRL(&db.CertificateRevocationListInfo{
		Number: 100, ExpiresAt: now.Add(time.Hour),
		Duration: time.Hour, DER: otherCRL,
	}); !errors.Is(err, db.ErrCRLOwnerConflict) {
		t.Fatalf("classic writer took over MTC CRL: %v", err)
	}
	if err := a.GenerateMTCCRL(context.Background(), engine, caDER, now); err != nil {
		t.Fatalf("MTC writer lost its CRL after a refused classic write: %v", err)
	}
	retained, err := crlStore.GetCRL()
	if err != nil || retained == nil || bytes.Equal(retained.DER, otherCRL) {
		t.Fatalf("classic CRL replaced the MTC CRL: %v", err)
	}
	acmeProvisioner, err := a.LoadProvisionerByName("acme")
	if err != nil {
		t.Fatal(err)
	}
	acmeProvider := acmeProvisioner.(*provisioner.ACME)
	acmeOptions, err := acmeProvider.AuthorizeSign(
		context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	data := x509util.NewTemplateData()
	data.SetSubjectAlternativeNames(x509util.SubjectAlternativeName{
		Type: x509util.DNSType, Value: "test.smallstep.com",
	})
	templateOption, err := provisioner.CustomTemplateOptions(
		acmeProvider.GetOptions(), data, x509util.DefaultLeafTemplate)
	if err != nil {
		t.Fatal(err)
	}
	acmeOptions = append(acmeOptions, templateOption)
	var acmeRequestID [32]byte
	acmeRequestID[0] = 77
	a.mtcRole = false
	if _, err := NewACMEMTCIssuer(a, engine, acmeProvisioner.GetID(), 32, nil, time.Minute); err == nil {
		t.Fatal("ordinary authority accepted an MTC issuer")
	}
	if _, err := a.SubmitACMEMTCWithContext(context.Background(), engine,
		acmeRequestID, acmeProvisioner.GetID(), csr,
		provisioner.SignOptions{}, acmeOptions...); err == nil {
		t.Fatal("ordinary authority accepted an MTC submission")
	}
	a.mtcRole = true
	if _, err := a.SubmitACMEMTCWithContext(context.Background(), engine,
		acmeRequestID, "wrong-provisioner", csr,
		provisioner.SignOptions{}, acmeOptions...); err == nil {
		t.Fatal("ACME MTC append accepted a different provisioner")
	}
	state, err = journal.State()
	if err != nil || state.Size != 4 {
		t.Fatalf("refused ACME MTC append changed log: %d, %v", state.Size, err)
	}
	acmeIndex, err := a.SubmitACMEMTCWithContext(context.Background(), engine,
		acmeRequestID, acmeProvisioner.GetID(), csr,
		provisioner.SignOptions{}, acmeOptions...)
	if err != nil || acmeIndex != 4 {
		t.Fatalf("authorized ACME MTC append: index=%d err=%v", acmeIndex, err)
	}
	retryIndex, err = a.SubmitACMEMTCWithContext(context.Background(), engine,
		acmeRequestID, acmeProvisioner.GetID(), csr,
		provisioner.SignOptions{}, acmeOptions...)
	if err != nil || retryIndex != acmeIndex {
		t.Fatalf("ACME MTC retry changed entry: %d, %v", retryIndex, err)
	}
	state, err = journal.State()
	if err != nil || state.Size != 5 {
		t.Fatalf("ACME MTC retry appended twice: %d, %v", state.Size, err)
	}
	adapter, err := NewACMEMTCIssuer(a, engine, acmeProvisioner.GetID(), 32, nil, time.Minute)
	if err != nil || adapter.Origin() != origin {
		t.Fatalf("ACME MTC adapter origin: %q, %v", adapter.Origin(), err)
	}
	csrHash := sha256.Sum256(csr.Raw)
	if err := adapter.BindMTCOrder(context.Background(), "acme-order",
		"acme-account", acmeRequestID, csrHash); err != nil {
		t.Fatalf("ACME MTC durable binding: %v", err)
	}
	refs, err := engine.ACMEOrdersAfter([32]byte{}, 1)
	if err != nil || len(refs) != 1 || refs[0].OrderID != "acme-order" ||
		refs[0].AccountID != "acme-account" || refs[0].CSRHash != csrHash {
		t.Fatalf("ACME MTC binding lookup: %v, %v", refs, err)
	}
	submitted, err := engine.ACMEOrderSubmitted(acmeRequestID)
	if err != nil || !submitted {
		t.Fatalf("ACME MTC append discovery: %v, %v", submitted, err)
	}
	retryIndex, err = adapter.SubmitACMEMTCWithContext(context.Background(),
		acmeRequestID, acmeProvisioner.GetID(), csr,
		provisioner.SignOptions{}, acmeOptions...)
	if err != nil || retryIndex != acmeIndex {
		t.Fatalf("ACME MTC adapter changed entry: %d, %v", retryIndex, err)
	}
}

func TestMTCIssuerCallbackNotCalledAfterWebhookRefusal(t *testing.T) {
	a := testAuthority(t)
	t.Cleanup(a.CloseForReload)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{"test.smallstep.com"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := jose.ReadKey("testdata/secrets/step_cli_key_priv.jwk",
		jose.WithPassword([]byte("pass")))
	if err != nil {
		t.Fatal(err)
	}
	ott, err := generateToken("test.smallstep.com", "step-cli",
		"https://example.com/sign", []string{"test.smallstep.com"},
		time.Now().UTC(), jwk)
	if err != nil {
		t.Fatal(err)
	}
	ctx := provisioner.NewContextWithMethod(context.Background(),
		provisioner.SignMethod)
	authorized, err := a.Authorize(ctx, ott)
	if err != nil {
		t.Fatal(err)
	}
	authorized = append(authorized, &mockWebhookController{
		authorizeErr: provisioner.ErrWebhookDenied,
	})
	called := false
	_, _, err = a.signX509WithIssuer(ctx, csr, provisioner.SignOptions{},
		func(*x509.Certificate, provisioner.Interface,
			*casapi.ProvisionerInfo,
		) ([]*x509.Certificate, error) {
			called = true
			return nil, nil
		}, authorized...)
	if err == nil || called {
		t.Fatalf("issuer callback ran after webhook refusal: called=%v err=%v",
			called, err)
	}
}
