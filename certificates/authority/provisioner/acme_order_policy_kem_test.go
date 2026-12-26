// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/stretchr/testify/require"
)

func TestACMEOrderPolicyKEM(t *testing.T) {
	key, err := mlkem.Generate(mlkem.MLKEM768)
	require.NoError(t, err)
	defer key.Destroy()
	public, err := key.PublicKey()
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	leaf := &x509.Certificate{PublicKey: public, DNSNames: []string{"order.example.test"}, KeyUsage: x509.KeyUsageKeyEncipherment,
		NotBefore: now, NotAfter: now.Add(time.Hour)}
	original := ACMEOrderPolicy{Version: 1, MinDuration: time.Minute, MaxDuration: 2 * time.Hour,
		Enrollment: &KEMEnrollment{AllowedMethods: []string{"acme-pop-01"}, DefaultMethod: "acme-pop-01", RequireCryptographicProof: true},
		KEM:        &KEMPolicy{AllowedProfiles: []string{"ML-KEM-768"}},
		Names:      &policy.X509PolicyOptions{AllowedNames: &policy.X509NameOptions{DNSDomains: []string{"order.example.test"}}}}
	raw := orderPolicyBytes(t, original)
	p, err := ParseACMEOrderPolicy(raw)
	require.NoError(t, err)
	require.NoError(t, p.CheckKEMCertificate("classic", leaf, SignOptions{}))
	require.Error(t, p.CheckSignedCertificate("classic", leaf, SignOptions{}))
	for _, name := range []string{"disabled", "profile", "composite-subject", "composite-issuer", "operation", "usage", "names", "duration", "ca"} {
		t.Run(name, func(t *testing.T) {
			p, err := ParseACMEOrderPolicy(raw)
			require.NoError(t, err)
			c := *leaf
			switch name {
			case "disabled":
				p.Enrollment = nil
			case "profile":
				p.KEM.AllowedProfiles = []string{"ML-KEM-512"}
			case "composite-subject":
				p.KEM.RequireCompositeSubject = true
			case "composite-issuer":
				p.KEM.RequireCompositeIssuer = true
			case "operation":
				p.Signature = &SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedOperations: []string{"revoke"}}
			case "usage":
				c.KeyUsage |= x509.KeyUsageDigitalSignature
			case "names":
				c.DNSNames = []string{"other.test"}
			case "duration":
				c.NotAfter = now.Add(3 * time.Hour)
			case "ca":
				c.IsCA = true
			}
			require.Error(t, p.CheckKEMCertificate("classic", &c, SignOptions{}))
		})
	}
}
