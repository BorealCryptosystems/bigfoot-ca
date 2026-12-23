// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestIssuingPathDepth(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	opts := fixture.options
	opts.Purpose = x509.ExtKeyUsageAny
	opts.MaxCertificates = 4
	norev := func(int, []pathSignedCertificate, []pathCertificate) error { return nil }
	for _, depth := range []int{0, 1} {
		var root []byte
		var parent *Certificate
		var previous *PrivateKey
		var path [][]byte
		for i := 0; i <= depth+1; i++ {
			key, err := Generate(MLDSA44Ed25519)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			tpl := &x509.Certificate{
				SerialNumber: big.NewInt(int64(i + 1)),
				Subject:      pkix.Name{CommonName: []string{"root", "first", "second"}[i]},
				NotBefore:    opts.Time.Add(-time.Hour), NotAfter: opts.Time.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			var der []byte
			if i == 0 {
				tpl.MaxPathLen, tpl.MaxPathLenZero = depth, depth == 0
				der, err = CreateCertificate(tpl, nil, pub, key, opts.DERLimits)
				root = der
			} else {
				der, err = CreateCertificateFromIssuer(tpl, parent, pub, previous, opts.DERLimits)
				path = append(path, der)
			}
			if err != nil {
				t.Fatal(err)
			}
			parent, err = ParseCertificate(der, opts.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			previous = key
			for _, role := range []pathTerminalRole{pathIssuer, pathRenewal, pathKEMIssuer} {
				_, err = verifyPathCore(root, path, opts, role, role == pathKEMIssuer, norev)
				if (err == nil) != (i <= depth) {
					t.Fatalf("depth %d, CA %d, role %d: %v", depth, i, role, err)
				}
			}
		}
	}
	if _, err := verifyPathCore(fixture.anchor, fixture.path, opts, pathRenewal, false, norev); err != nil {
		t.Fatalf("renewal counted a leaf as a CA: %v", err)
	}
	if _, err := verifyPathCore(fixture.anchor, [][]byte{fixture.anchor}, opts, pathIssuer, false, norev); err == nil {
		t.Fatal("repeated anchor accepted")
	}
}

type countedComponent struct {
	crypto.Signer
	closed int
}

func (c *countedComponent) Close() error {
	c.closed++
	return nil
}

func TestKMSAttemptCleanup(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("requires Go 1.27")
	}
	const p = MLDSA44Ed25519
	manager, pq, trad := unitKMSKeys(t, p)
	left, right := &countedComponent{Signer: pq}, &countedComponent{Signer: trad}
	manager.signers["pq"], manager.signers["traditional"] = left, right
	spki, err := EnrollKMSPublicKey(manager, p, unitPQReference, unitTraditionalReference, testDERLimits)
	if err != nil || left.closed != 1 || right.closed != 1 {
		t.Fatal("enrollment leaked components")
	}
	open := func() (*KMSSigner, error) {
		return OpenKMSSigner(manager, p, unitPQReference, unitTraditionalReference, spki, testDERLimits)
	}
	signer, err := open()
	if err != nil {
		t.Fatal(err)
	}
	if signer.Close() != nil || signer.Close() != nil || left.closed != 2 || right.closed != 2 {
		t.Fatal("close is not idempotent")
	}
	if _, err := signer.Sign([]byte("closed"), nil); err == nil {
		t.Fatal("closed pair signed")
	}
	_, _, other := unitKMSKeys(t, p)
	right.Signer = other
	if _, err := open(); err == nil || left.closed != 3 || right.closed != 3 {
		t.Fatal("binding failure leaked handles")
	}
	right.Signer = pq
	if _, err := open(); err == nil || left.closed != 4 || right.closed != 4 {
		t.Fatal("invalid public key leaked handles")
	}
	delete(manager.signers, "traditional")
	if _, err := open(); err == nil || left.closed != 5 || right.closed != 4 {
		t.Fatal("second open failure leaked first handle")
	}
}
