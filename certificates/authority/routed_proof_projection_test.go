// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/stretchr/testify/require"
)

func TestRoutedProofProjection(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "projection root"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "projection leaf"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &key.PublicKey, key)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, &key.PublicKey, key)
	require.NoError(t, err)
	pair, err := composite.Generate(composite.MLDSA44Ed25519)
	require.NoError(t, err)
	defer pair.Destroy()
	public, err := pair.PublicKey()
	require.NoError(t, err)
	pairRoot, err := composite.CreateCertificate(rootTemplate, nil, public, pair, issuerDERLimits)
	require.NoError(t, err)
	parsedPairRoot, err := composite.ParseCertificate(pairRoot, issuerDERLimits)
	require.NoError(t, err)
	both, err := composite.CreateCertificateFromIssuer(leafTemplate, parsedPairRoot, public, pair, issuerDERLimits)
	require.NoError(t, err)
	pairSubject, err := composite.CreateCompositeSubjectCertificate(leafTemplate, rootDER, public, key, issuerDERLimits)
	require.NoError(t, err)
	pairSignature, err := composite.CreateMixedCertificate(leafTemplate, pairRoot, &key.PublicKey, pair, issuerDERLimits)
	require.NoError(t, err)
	type projectionCase struct {
		name   string
		leaf   []byte
		issuer []byte
	}
	cases := []projectionCase{
		{name: "classic", leaf: leafDER, issuer: rootDER},
		{name: "composite pair", leaf: both, issuer: pairRoot},
		{name: "composite subject", leaf: pairSubject, issuer: rootDER},
		{name: "composite signature", leaf: pairSignature, issuer: pairRoot},
	}
	for _, mode := range []slhdsa.Mode{slhdsa.Pure, slhdsa.Hash} {
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		require.NoError(t, err)
		slh, err := slhdsa.GenerateKey(rand.Reader, profile)
		require.NoError(t, err)
		der, err := composite.CreateSLHSubjectCertificateFromIssuer(leafTemplate, rootDER, slh.PublicKey(), key, issuerDERLimits)
		require.NoError(t, err)
		cases = append(cases, projectionCase{
			name:   profile.String(),
			leaf:   der,
			issuer: rootDER,
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaf, err := composite.ParseMixedCertificate(tc.leaf, issuerDERLimits)
			require.NoError(t, err)
			require.False(t, leaf.IsCA)
			issuer, err := composite.ParseMixedCertificate(tc.issuer, issuerDERLimits)
			require.NoError(t, err)
			chain, err := projectRoutedProofChain([]*x509.Certificate{leaf, issuer})
			require.NoError(t, err)
			require.Len(t, chain, 2)
			require.Equal(t, tc.leaf, chain[0].RawDER())
			require.Equal(t, tc.issuer, chain[1].RawDER())
			_, err = projectRoutedProofChain([]*x509.Certificate{leaf, leaf})
			require.ErrorIs(t, err, casapi.ErrX509Variant, "an issuer must still have CA usage")
		})
	}
	for _, invalid := range [][]*x509.Certificate{nil, {root}, {nil, root}, {root, nil}, {{Raw: []byte{0}}, root}, make([]*x509.Certificate, composite.MaxTransportCertificates+1)} {
		_, err := projectRoutedProofChain(invalid)
		require.ErrorIs(t, err, casapi.ErrX509Variant)
	}
}
