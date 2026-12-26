// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
)

func orderPolicyBytes(t *testing.T, p ACMEOrderPolicy) []byte {
	t.Helper()
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	return raw
}

func TestACMEOrderPolicyCapture(t *testing.T) {
	p := &ACME{Name: "orders", Type: "ACME",
		SignaturePolicy: &SignaturePolicy{AllowedProfiles: []string{"ECDSA"}},
		Options: &Options{X509: &X509Options{
			AllowedNames: &policy.X509NameOptions{DNSDomains: []string{"example.test"}},
		}},
	}
	require.NoError(t, p.Init(Config{Claims: globalProvisionerClaims}))
	raw, err := p.CaptureOrderPolicy()
	require.NoError(t, err)
	p.SignaturePolicy.AllowedProfiles[0] = "ML-DSA-44"
	p.Options.X509.AllowedNames.DNSDomains[0] = "changed.test"
	snapshot, err := ParseACMEOrderPolicy(raw)
	require.NoError(t, err)
	require.Equal(t, []string{"ECDSA"}, snapshot.Signature.AllowedProfiles)
	require.Equal(t, []string{"example.test"}, snapshot.Names.AllowedNames.DNSDomains)
	require.Equal(t, p.ctl.Claimer.MaxTLSCertDuration(), snapshot.MaxDuration)
	require.NotContains(t, string(raw), "webhook")
	_, err = (&ACME{}).CaptureOrderPolicy()
	require.Error(t, err)
}

func TestACMEOrderPolicyEncoding(t *testing.T) {
	p := ACMEOrderPolicy{Version: 1, MinDuration: time.Minute, MaxDuration: time.Hour}
	raw := orderPolicyBytes(t, p)
	for name, invalid := range map[string][]byte{
		"absent": nil, "empty": {}, "malformed": []byte("{"),
		"space":   append([]byte(" "), raw...),
		"unknown": bytes.Replace(raw, []byte("{"), []byte("{\"unknown\":1,"), 1),
		"large":   bytes.Repeat([]byte(" "), MaxACMEOrderPolicyBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseACMEOrderPolicy(invalid)
			require.Error(t, err)
		})
	}
	for name, change := range map[string]func(*ACMEOrderPolicy){
		"version":   func(p *ACMEOrderPolicy) { p.Version++ },
		"minimum":   func(p *ACMEOrderPolicy) { p.MinDuration = 0 },
		"maximum":   func(p *ACMEOrderPolicy) { p.MaxDuration = time.Second },
		"algorithm": func(p *ACMEOrderPolicy) { p.Signature = &SignaturePolicy{AllowedProfiles: []string{"unknown"}} },
		"names": func(p *ACMEOrderPolicy) {
			p.Names = &policy.X509PolicyOptions{DeniedNames: &policy.X509NameOptions{IPRanges: []string{"bad/cidr"}}}
		},
		"partial-kem": func(p *ACMEOrderPolicy) { p.KEM = &KEMPolicy{AllowedProfiles: []string{"ML-KEM-768"}} },
	} {
		t.Run(name, func(t *testing.T) {
			other := p
			change(&other)
			_, err := ParseACMEOrderPolicy(orderPolicyBytes(t, other))
			require.Error(t, err)
		})
	}
}

func TestACMEOrderPolicyFinalCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	base := &x509.Certificate{PublicKey: &key.PublicKey, DNSNames: []string{"example.test"},
		NotBefore: now, NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	initial := ACMEOrderPolicy{Version: 1, MinDuration: time.Minute, MaxDuration: 2 * time.Hour,
		Signature: &SignaturePolicy{AllowedProfiles: []string{"ECDSA"},
			AllowedKeyUsages: []string{"digitalSignature"}, AllowedECDSACurves: []string{"P-256"},
			AllowedExtendedKeyUsages: []string{"serverAuth"}},
		Names: &policy.X509PolicyOptions{AllowedNames: &policy.X509NameOptions{DNSDomains: []string{"example.test"}}},
	}
	p, err := ParseACMEOrderPolicy(orderPolicyBytes(t, initial))
	require.NoError(t, err)
	require.NoError(t, p.CheckSignedCertificate("classic", base, SignOptions{}))
	for name, change := range map[string]func(*x509.Certificate){
		"name":     func(c *x509.Certificate) { c.DNSNames = []string{"other.test"} },
		"ca":       func(c *x509.Certificate) { c.IsCA = true },
		"usage":    func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment },
		"extended": func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		"duration": func(c *x509.Certificate) { c.NotAfter = c.NotBefore.Add(3 * time.Hour) },
		"short":    func(c *x509.Certificate) { c.NotAfter = c.NotBefore.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			c := *base
			change(&c)
			require.Error(t, p.CheckSignedCertificate("classic", &c, SignOptions{}))
		})
	}
	require.Error(t, p.CheckSignedCertificate("classic", base, SignOptions{Backdate: -time.Second}))
	invalid := *p
	invalid.MinDuration = 0
	require.Error(t, invalid.CheckSignedCertificate("classic", base, SignOptions{}))
	p.MaxDuration = math.MaxInt64
	require.Error(t, p.CheckSignedCertificate("classic", base, SignOptions{Backdate: time.Second}))
}
