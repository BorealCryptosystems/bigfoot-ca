// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

// A coherent, correctly bound pair of records does not excuse a weakened
// issuer rule. Keep enough independent votes to meet the numeric threshold.
func TestGenerationDurableIssuer(t *testing.T) {
	document, now := generationDocumentFixture(t)
	public := func() []byte {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		return key.Public().(*mldsa.PublicKey).Bytes()
	}
	document.Distribution = "c2sp-private"
	document.PolicyVersion = 1
	document.MinimumValid = 2
	document.Limits.MaxCosignatures = 3
	document.Cosigners = append(document.Cosigners,
		GenerationCosigner{ID: []byte{2}, Role: "mirror", Algorithm: "ML-DSA-44", Public: public(), Required: true},
		GenerationCosigner{ID: []byte{3}, Role: "witness", Algorithm: "ML-DSA-44", Public: public()})
	identity, err := document.Instance.Identity()
	require.NoError(t, err)
	const maxPolicy = 1 << 20
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, scenario := range []string{"valid", "missing", "optional", "swapped"} {
			t.Run(driver+"/"+scenario, func(t *testing.T) {
				d := cloneGenerationDocument(t, document)
				switch scenario {
				case "missing":
					d.Cosigners = d.Cosigners[1:]
				case "optional":
					d.Cosigners[0].Required = false
				case "swapped":
					key, err := mldsa.GenerateKey(mldsa.MLDSA44())
					require.NoError(t, err)
					d.Cosigners[0].Public = key.Public().(*mldsa.PublicKey).Bytes()
				}
				payload, err := json.Marshal(d)
				require.NoError(t, err)
				wire, err := EncodeTrustGenerationV1(d, now, maxPolicy)
				if scenario == "valid" {
					require.NoError(t, err)
					require.Equal(t, payload, wire)
				} else {
					require.ErrorIs(t, err, certificate.ErrCertificate)
					require.Nil(t, wire)
				}

				// Seed the two real NoSQL domains below policy admission.
				// Preserve canonical encoding, digest, pin and version so the
				// read must fail specifically on the issuer relationship.
				pair := openGenerationTestPair(t, driver)
				for _, domain := range []*generationDomain{&pair.configuration, &pair.anchor} {
					domain.identity = identity
					domain.maxPolicy = maxPolicy
				}
				before, err := pair.capture(t.Context())
				require.NoError(t, err)
				security := generationSecurity{Identity: identity, Version: d.PolicyVersion, Digest: sha256.Sum256(payload),
					Revocation: generationRevocationNotRequired, Assurance: generationAssurance{Mode: generationValidationLocal}}
				require.NoError(t, pair.publish(t.Context(), before, security, payload))
				reader, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, d.Instance, maxPolicy)
				require.NoError(t, err)
				snapshot, err := reader.ReadGeneration(t.Context(), now)
				if scenario == "valid" {
					require.NoError(t, err)
					require.Equal(t, security.Digest, snapshot.Digest)
				} else {
					require.ErrorIs(t, err, certificate.ErrCertificate)
					require.Zero(t, snapshot)
				}
			})
		}
	}
}
