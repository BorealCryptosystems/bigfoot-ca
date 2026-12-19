// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// These fixtures preserve negative assertions in the external worker tests
// without exposing test-only mutations in the production API.
func TLSFixture(t *testing.T) (*x509.CertPool, tls.Certificate,
	tls.Certificate, tls.Certificate,
) {
	return testTLS(t)
}

func testPKIXRoot(t *testing.T, now time.Time) ([]byte,
	*x509.Certificate, ed25519.PrivateKey,
) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template,
		template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, cert, private
}

func PKIXRootFixture(t *testing.T, now time.Time) ([]byte,
	*x509.Certificate, ed25519.PrivateKey,
) {
	return testPKIXRoot(t, now)
}

func SignedCheckpointFixture(ctx context.Context, distribution PrivateDistribution) error {
	_, _, err := distribution.signedCheckpoint(ctx)
	return err
}

func MismatchedLandmarkFixture(subtree VerifiedSubtree) VerifiedSubtree {
	subtree.landmarkNumber++
	return subtree
}

func ExpiredPolicyFixture(subtree VerifiedSubtree, expiry time.Time) VerifiedSubtree {
	subtree.policyExpiry = expiry.Unix()
	return subtree
}

func ReplacedTreeFixture(subtree VerifiedSubtree,
	tree certificate.TrustedSubtree,
) VerifiedSubtree {
	subtree.tree = tree
	return subtree
}

func FetchTrustedSubtreeFixture(ctx context.Context, client DistributionClient,
	trust certificate.Trust, index uint64,
) error {
	_, _, err := client.fetchTrustedSubtree(ctx, trust, index)
	return err
}
