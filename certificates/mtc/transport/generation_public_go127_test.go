// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/stretchr/testify/require"
)

// The caller supplies the real journal, view, mirror and worker output.
// Public handlers serve those components; the CRL is an actual signed DER
// file served by Go's file server, not a simulated authority response.
func checkGenerationPublicDistribution(t *testing.T, source PrivateDistribution, replica *mirror.Replica, caKey *mldsa.PrivateKey, relativeDER []byte) {
	t.Helper()
	now := time.Now().UTC()
	public, err := NewPublicDistribution(source, time.Hour, "/ca")
	require.NoError(t, err)
	require.NoError(t, public.Promote(t.Context()))
	publicMirror, err := NewPublicMirrorDistribution(replica, 1<<20, 2, time.Hour, "/mirror")
	require.NoError(t, err)
	require.NoError(t, publicMirror.Promote(t.Context()))
	dir := t.TempDir()
	mux := http.NewServeMux()
	mux.Handle("/ca/", public.Handler())
	mux.Handle("/mirror/", publicMirror.Handler())
	mux.Handle("/status/", http.StripPrefix("/status/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		http.FileServer(http.Dir(dir)).ServeHTTP(w, r)
	})))
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	rootDER, root, rootKey := PKIXRootFixture(t, now)
	name, err := certificate.IssuerName(source.CAID)
	require.NoError(t, err)
	capability, err := certificate.EncodeMTCACapability(1, 4)
	require.NoError(t, err)
	prefix, err := asn1.MarshalWithParams(server.URL+"/ca", "ia5")
	require.NoError(t, err)
	prefixes, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: prefix})
	require.NoError(t, err)
	caDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(8), RawSubject: name, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: source.CAID,
		ExtraExtensions: []pkix.Extension{
			{Id: mtc.CertificationAuthoritySHA256OID(), Critical: true, Value: capability},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}, Value: prefixes},
		},
	}, root, caKey.Public(), rootKey)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	writeCRL := func(number int64, next time.Time, entries []x509.RevocationListEntry) {
		t.Helper()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: next,
			RevokedCertificateEntries: entries,
		}, issuer, caKey)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "current.crl"), der, 0600))
	}
	writeCRL(1, now.Add(30*time.Minute), nil)
	document := truststate.TrustGenerationV1{
		FormatVersion: 1,
		Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: "public-network-test",
			CAID: source.CAID, CAAlgorithm: "ML-DSA-44", CAPublic: source.CAPublic.Bytes(), MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: now.Add(time.Hour).Unix(), Distribution: "c2sp-public",
		Validation: truststate.GenerationValidation{Mode: "local"}, LogRange: truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners: []truststate.GenerationCosigner{
			{ID: source.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: source.CAPublic.Bytes(), Required: true},
			{ID: source.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: source.MirrorPublic.Bytes(), Required: true},
		},
		Public: &truststate.GenerationPublicTransport{CAPrefixURL: server.URL + "/ca", MirrorPrefixURL: server.URL + "/mirror",
			CRLURL: server.URL + "/status/current.crl", TransportRootsDER: [][]byte{server.Certificate().Raw}},
		MinimumValid: 2, Revocation: "crl", MaxCRLBytes: 1 << 20, MaxCRLEntries: 10,
		Mode: certificate.TrustPKIX, CACertificateDER: caDER, RootsDER: [][]byte{rootDER},
		Purpose: x509.ExtKeyUsageServerAuth, DNSName: "example.test",
		MaxChainCertificates: 3, MaxChainBytes: 256 << 10, MaxNameWork: 10000, MaxPolicyWork: 10000,
		Limits: certificate.DefaultLimits(),
	}
	storeDir := t.TempDir()
	state, err := truststate.OpenGenerationFilesForBootstrap(t.Context(), filepath.Join(storeDir, "configuration"),
		filepath.Join(storeDir, "anchor"), document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, state.Close()) })
	apply := func() {
		t.Helper()
		wire, err := truststate.EncodeTrustGenerationV1(document, time.Now().UTC(), 1<<20)
		require.NoError(t, err)
		prepared, err := state.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{
			PolicyVersion: document.PolicyVersion, Digest: sha256.Sum256(wire), Validation: document.Validation,
		}, nil, time.Now().UTC())
		require.NoError(t, err)
		_, err = state.ApplyGeneration(t.Context(), prepared, time.Now().UTC())
		require.NoError(t, err)
	}
	apply()
	client := GenerationPublicClient{State: state.GenerationStore, LogNumber: 1, Timeout: 300 * time.Second,
		Limits: GenerationDistributionLimits{MaxCheckpointBytes: 65536, MaxLandmarkBytes: 8192,
			MaxActiveLandmarks: 8, MaxTileRequests: 20, MaxPolicyBytes: 1 << 20,
			MaxEntryBundleBytes: 65536, MaxCheckpointAge: time.Hour, MaxFutureSkew: time.Minute}}
	view, err := client.OpenTrust(t.Context())
	require.NoError(t, err)
	live, err := client.FetchTrustedSubtree(t.Context(), 2)
	require.NoError(t, err)
	leaf, err := live.VerifyRelative(t.Context(), relativeDER, time.Now().UTC())
	require.NoError(t, err)
	_, err = live.VerifyStandalone(t.Context(), relativeDER, time.Now().UTC())
	require.NoError(t, err)
	heads, err := state.ExportGenerationHeads(t.Context())
	require.NoError(t, err)
	require.Len(t, heads.Heads, 1)
	require.Equal(t, uint64(3), heads.Heads[0].Size)
	snapshot, err := state.ReadGeneration(t.Context(), time.Now().UTC())
	require.NoError(t, err)
	require.Empty(t, snapshot.Document.Logs)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = client.FetchTrustedSubtree(ctx, 2)
	require.ErrorIs(t, err, context.Canceled)
	for _, mutate := range []func(*GenerationPublicClient){
		func(c *GenerationPublicClient) { c.Limits.MaxEntryBundleBytes = 1 },
		func(c *GenerationPublicClient) { c.Limits.MaxEntryBundleBytes = 1<<63 - 1 },
		func(c *GenerationPublicClient) { c.LogNumber = 2 },
	} {
		bad := client
		mutate(&bad)
		_, err = bad.FetchTrustedSubtree(t.Context(), 2)
		require.Error(t, err)
	}
	writeCRL(2, now.Add(30*time.Minute), []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: now.Add(-time.Second)}})
	updated, err := client.FetchTrustedSubtree(t.Context(), 2)
	require.NoError(t, err)
	_, err = updated.VerifyRelative(t.Context(), relativeDER, time.Now().UTC())
	require.Error(t, err, "fresh revocation ignored")
	require.ErrorIs(t, live.Current(t.Context(), time.Now().UTC()), truststate.ErrGenerationCRLChanged)
	require.ErrorIs(t, view.Current(t.Context(), time.Now().UTC()), truststate.ErrGenerationCRLChanged)
	writeCRL(1, now.Add(30*time.Minute), nil)
	_, err = client.OpenTrust(t.Context())
	require.Error(t, err, "CRL rollback accepted")
	writeCRL(3, now, nil)
	_, err = client.OpenTrust(t.Context())
	require.Error(t, err, "expired CRL accepted")
	writeCRL(3, now.Add(30*time.Minute), nil)
	document.PolicyVersion++
	document.Public.CAPrefixURL = server.URL + "/unadvertised"
	apply()
	_, err = client.OpenTrust(t.Context())
	require.Error(t, err, "unadvertised CA prefix accepted")
	document.PolicyVersion++
	document.Public.CAPrefixURL = server.URL + "/ca"
	witness, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	document.Cosigners = append(document.Cosigners, truststate.GenerationCosigner{ID: []byte{0x81, 0xfd, 0x59, 3},
		Role: "witness", Algorithm: "ML-DSA-44", Public: witness.Public().(*mldsa.PublicKey).Bytes(), Required: true})
	document.MinimumValid, document.Limits.MaxCosignatures = 3, 3
	apply()
	_, err = client.FetchTrustedSubtree(t.Context(), 2)
	require.Error(t, err, "public acquisition reduced quorum to two")
	require.ErrorIs(t, updated.Current(t.Context(), time.Now().UTC()), truststate.ErrGenerationChanged)
}
