// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"testing"
)

func (r *functionReview) reviewIssuerPipeline(t *testing.T) {
	r.add(t, "certificates/acme", internalOnly, "authenticated order creation and finalization own complete-set, predecessor and provisioner checks; these helpers neither reserve nor authorize issuance",
		"CheckReplacement ReplacementLink ReplacementOverlapAllowed ValidOrderIdentifiers")
	r.add(t, "certificates/acme", sdkOnly, "preserves the wrapped diagnostic for protocol and client error handling without another effect", "Error.Unwrap")
	r.add(t, "crypto/composite", sdkOnly, "bounded public representation and verification helpers consumed by identity, registry and CRL readers; caller still owns pinned trust, freshness and authorization",
		"PrepareDirectoryValue IssuerParentStatus RevocationTarget.AllowsDistributionPoint")
	r.add(t, "crypto/composite", sdkOnly, "low-level immutable certificate or CRL preparation for the selected issuer; authorized issuance and publication own reservations, signer custody and durable results, never a separate unsigned signing endpoint",
		"PrepareRoutedLeaf PrepareRoutedKEMLeaf PrepareRoutedAttestedLeaf MarshalUnsignedIssuerCRL RoutedLeaf.TBSHash RoutedLeaf.MaxDERSize RoutedLeaf.Sign RoutedLeaf.SignComposite")
	r.add(t, "cli/utils/cautils", fullAccess, "native sign API and SDK consumed by certificate/sign commands; result-bearing variant preserves the issuance reference on a local output error",
		"CertificateFlow.Sign CertificateFlow.SignWithResult")
	r.add(t, "cli/utils/cautils", sdkOnly, "client-side command building blocks; provisioner discovery precedes local key creation and token confirmation binds the exact CSR, while authorization remains on the CA",
		"CertificateFlow.PrepareCertificateAuthorization CertificateFlow.CreateAuthorizedSignRequest")
	r.add(t, "cli/utils/cautils", sdkOnly, "command presentation and explicit CRL retrieval helpers; preserve durable references and separate recording from publication, without ambient CA credentials or an automatic retry",
		"ReportIssuanceResult NewCRLPublicationClient PublicationCheck.ReportWithReference")
}

func TestIssuerPipelineInventory(t *testing.T) {
	r := reviewedFunctions(t)
	for key, want := range map[string]functionClass{
		"certificates/acme.CheckReplacement":                            internalOnly,
		"certificates/acme.ValidOrderIdentifiers":                       internalOnly,
		"certificates/acme.Error.Unwrap":                                sdkOnly,
		"crypto/composite.IssuerParentStatus":                           sdkOnly,
		"crypto/composite.RoutedLeaf.SignComposite":                     sdkOnly,
		"crypto/composite.MarshalUnsignedIssuerCRL":                     sdkOnly,
		"cli/utils/cautils.CertificateFlow.SignWithResult":              fullAccess,
		"cli/utils/cautils.CertificateFlow.CreateAuthorizedSignRequest": sdkOnly,
		"cli/utils/cautils.NewCRLPublicationClient":                     sdkOnly,
	} {
		got, ok := r.decisions[key]
		if !ok || got.class != want || got.reason == "" {
			t.Errorf("%s: got %v, want %s with rationale", key, got, want)
		}
	}
}

func TestIssuerPipelineInventoryRejectsUnreviewed(t *testing.T) {
	files, tree := fixtureAST(t, "package candidate\nfunc (p *RoutedLeaf) SignAnother() {}")
	fn := tree.Decls[0].(*ast.FuncDecl)
	r := functionReview{groups: map[string]bool{"crypto/composite": true}}
	if got := r.classify("crypto/composite", "RoutedLeaf.", fn, files); got.class != unwired {
		t.Errorf("unreviewed signing primitive inherited %s", got.class)
	}
}
