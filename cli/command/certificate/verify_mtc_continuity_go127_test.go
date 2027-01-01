// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"os"
	"testing"
	"time"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Reserve the only approved endpoint. The listener observes attempts
// without issuing a TLS identity, serving any data or impersonating LDP.
func TestGenerationOfflineContinuity(t *testing.T) {
	f := newGenerationCLIFixture(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan int, 1)
	go func() {
		calls := 0
		for {
			c, err := listener.Accept()
			if err != nil {
				done <- calls
				return
			}
			calls++
			if err := c.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	t.Cleanup(func() {
		require.NoError(t, listener.Close())
		require.Zero(t, <-done, "offline verification contacted the approved endpoint")
	})
	f.document.Continuity = &truststate.ContinuityPolicy{
		Sources: []string{"files", "ldp-amendment-v3"}, AllowBootstrap: true, MaxAgeSeconds: 300,
	}
	f.document.LDP = &ldp.RetrievalPolicy{
		ExperimentalOID: "1.3.6.1.4.1.64829.2.99", AllowedBaseURIs: []string{"https://" + listener.Addr().String() + "/1/ldp"},
		AllowedCIDRs: []string{"127.0.0.0/8"}, MaxURIBytes: 2048, MaxResponseBytes: 1 << 20, MaxLandmarkBytes: 1 << 16,
		MaxActiveLandmarks: 256, MaxProofs: 4, MaxHashesPerProof: 96, MaxSignatures: 2, TimeoutSeconds: 30, MaxCheckpointAgeSeconds: 300,
	}
	ext, err := ldp.BuildExtension(f.document.LDP.ExperimentalOID, f.document.LDP.AllowedBaseURIs, 1, 2048)
	require.NoError(t, err)
	der, err := os.ReadFile(f.certificate)
	require.NoError(t, err)
	template, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	template.ExtraExtensions = []pkix.Extension{ext}
	caID := f.document.Instance.CAID
	entry, tbs, err := mtccert.BuildEntry(template, template.RawSubjectPublicKeyInfo, caID, 1, 0, f.document.Limits)
	require.NoError(t, err)
	root := merkle.LeafHash(entry)
	origin, err := mtccert.LogOrigin(caID, 1)
	require.NoError(t, err)
	vote, err := f.signer.Sign(origin, 0, 0, 1, root)
	require.NoError(t, err)
	proof := merkle.Proof{Subtree: merkle.Interval{Start: 0, End: 1}, Signatures: []merkle.Cosignature{{ID: caID, Signature: vote.Bytes}}}
	standalone, err := mtccert.Assemble(tbs, proof, f.document.Limits)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.certificate, standalone, 0600))
	leaf, err := x509.ParseCertificate(standalone)
	require.NoError(t, err)
	uris, err := ldp.ParseExtension(leaf, f.document.LDP.ExperimentalOID, 1, 2048)
	require.NoError(t, err)
	require.Equal(t, f.document.LDP.AllowedBaseURIs, uris)
	sig, err := f.signer.Sign(origin, uint64(time.Now().Unix()), 0, 1, root)
	require.NoError(t, err)
	line, err := f.signer.NoteLine(sig)
	require.NoError(t, err)
	note, err := cosign.NoteText(origin, 1, root)
	require.NoError(t, err)
	f.proof.Root = root
	f.proof.Cosigners[0].Note = append(append(note, '\n'), line...)
	f.document.Logs[0].Retained[0].Subtrees[0].Hash = root[:]
	for _, retained := range []bool{true, false} {
		flags := f.writePolicy(t)
		if !retained {
			flags = append(flags, "--generation-evidence=")
		}
		_, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), append(flags, f.policy, f.configuration, f.anchor)...)
		require.NoError(t, err)
		before := f.snapshotFiles(t)
		args := append(f.identityFlags(), "--generation", "--log-number=1", "--trust-policy="+f.policy,
			"--trust-state-config="+f.configuration, "--trust-state-anchor="+f.anchor, "--representation=standalone", f.certificate)
		_, err = runGenerationCLI(t, verifyMTCCommand(), args...)
		if retained {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, mtccert.ErrCertificate)
		}
		output, err := runGenerationCLI(t, mtcTrustHeadsCommand(), append(f.identityFlags(), f.configuration, f.anchor)...)
		require.NoError(t, err)
		heads, err := truststate.DecodeGenerationHeads(output, 1<<20)
		require.NoError(t, err)
		require.Equal(t, []truststate.GenerationHead{{Log: 1, Size: 1, Root: root}}, heads.Heads)
		require.Equal(t, before, f.snapshotFiles(t))
		f.document.PolicyVersion++
		f.document.Logs = nil
	}
}
