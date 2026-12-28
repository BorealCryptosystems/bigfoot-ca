// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"testing"
)

func (r *functionReview) reviewIssuerUtilities(t *testing.T) {
	r.add(t, "crypto/identity", sdkOnly, "bounded public-material identities for embedding policy and role checks; comparison never grants trust, key possession or signing permission",
		`
		ParseDN ParseSPKI DistinguishedName.Canonical DistinguishedName.Digest DistinguishedName.Equal
		DistinguishedName.RawDER PublicKey.AlgorithmOID PublicKey.Canonical PublicKey.Components
		PublicKey.Digest PublicKey.Equal PublicKey.GuardMaterial PublicKey.ParametersDER
		PublicKey.RawDER PublicKey.SharesMaterial`)
	r.add(t, "crypto/nssdb", sdkOnly, "low-level NSS embedding interface under local file custody through nosql/nssstore; private objects and destructive store operations are not remote CA endpoints",
		`
		New NSSDB.Close NSSDB.AddCertificate NSSDB.AddPrivateKey NSSDB.AddPublicKey
		NSSDB.DeleteCertificate NSSDB.DeleteCertificatesByName NSSDB.DeleteObject
		NSSDB.DeleteObjectPrivate NSSDB.DeleteObjectPublic NSSDB.GetMetadata NSSDB.GetObject
		NSSDB.GetObjectPrivate NSSDB.GetObjectPublic NSSDB.GetPassword NSSDB.Import
		NSSDB.InsertPrivate NSSDB.InsertPublic NSSDB.ListCertificateObjects NSSDB.ListObjects
		NSSDB.ListObjectsPrivate NSSDB.ListObjectsPublic NSSDB.Reset Object.Print Object.ToECPublicKey
		Object.ToX509Certificate Object.Validate Object.ValidateULong`)
	r.add(t, "certificates/mtc/effect", internalOnly, "MTC protocol-owned value checks and transaction steps; callers authenticate the effect and own the nosql transaction, with no separate operator action",
		`
		BeginTransaction Claim.Valid CompleteTransaction InitTransaction LookupTransaction
		ParsePublicSnapshot PayloadDigest PublicCheckpointProof.Valid PublicPromotionClaim
		PublicRefresh.Claim PublicSnapshot.Marshal PublicSnapshotResult ReadPublicSnapshotTransaction
		WritePublicSnapshotTransaction`)
}

func TestIssuerUtilityInventory(t *testing.T) {
	r := reviewedFunctions(t)
	for key, want := range map[string]functionClass{
		"crypto/identity.ParseSPKI":                              sdkOnly,
		"crypto/identity.PublicKey.SharesMaterial":               sdkOnly,
		"crypto/nssdb.NSSDB.GetObjectPrivate":                    sdkOnly,
		"crypto/nssdb.NSSDB.Reset":                               sdkOnly,
		"certificates/mtc/effect.BeginTransaction":               internalOnly,
		"certificates/mtc/effect.ReadPublicSnapshotTransaction":  internalOnly,
		"certificates/mtc/effect.WritePublicSnapshotTransaction": internalOnly,
	} {
		got, ok := r.decisions[key]
		if !ok || got.class != want || got.reason == "" {
			t.Errorf("%s: got %v, want %s with rationale", key, got, want)
		}
	}
}

func TestIssuerUtilityInventoryRejectsUnreviewed(t *testing.T) {
	for _, pkg := range []string{"crypto/identity", "crypto/nssdb", "certificates/mtc/effect"} {
		files, tree := fixtureAST(t, "package candidate\nfunc AnotherOperation() {}")
		fn := tree.Decls[0].(*ast.FuncDecl)
		r := functionReview{groups: map[string]bool{pkg: true}}
		if got := r.classify(pkg, "", fn, files); got.class != unwired {
			t.Errorf("%s inherited %s", pkg, got.class)
		}
	}
}
