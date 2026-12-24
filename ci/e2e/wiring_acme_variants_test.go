// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"strings"
	"testing"
)

// One mounted JWS endpoint can serve independently implemented operations.
// The directory always returns the canonical links, including when requested
// through /2.0/acme. Do not invent a second set of signed URLs for the alias.
type acmeVariant struct {
	name, sdk, cli, effect, tests string
}

var acmeSpecializations = map[string][]acmeVariant{
	"NewAccount": {
		{"generic", "RegisterGenericACMEAccountContext", "exception: SDK caller controls directory terms and external account binding",
			"register the selected account after checking consent and binding", "TestRegisterGenericACMEAccountRequiresConsentAndBinding"},
	},
	"NewOrder": {
		{"generic", "NewGenericOrderContext NewGenericOrderWithProfileContext", "exception: SDK caller owns generic order intent and profile selection",
			"check signed profile and server response", "TestGenericOrderProfileSignedRequestAndResponse"},
		{"MTC", "NewTrackedOrderContext", "certificate/issue-mtc",
			"persist account and order URLs before the authorization challenge", "TestMTCRevocationCLI"},
	},
	"Order": {
		{"MTC", "FetchMTCOrderContext", "certificate/issue-mtc certificate/retrieve-mtc",
			"check replacement and readiness, resume using the same order", "TestMTCRevocationCLI"},
	},
	"Authz": {
		{"MTC", "GetAuthzContext", "certificate/issue-mtc",
			"read ACME authorization for MTC identifiers", "TestMTCRevocationCLI"},
	},
	"Challenge": {
		{"generic", "GetGenericChallengeContext ActivateGenericChallengeContext", "exception: SDK caller controls challenge solving and progression",
			"bind the returned challenge to the requested URL", "TestStrictGetChallengeRejectsBodyURLMismatch"},
		{"KEM", "ValidateKEMChallengeContext", "ca/certificate",
			"validate proof of possession against the order key", "TestPoPRealACMEIssuance"},
		{"MTC", "ValidateChallengeContext GetChallengeContext", "certificate/issue-mtc",
			"authorize the MTC order with HTTP-01", "TestMTCRevocationCLI"},
	},
	"Finalize": {
		{"generic", "FinalizeGenericOrderContext", "exception: SDK caller manages order intent and verifies the returned snapshot",
			"validate the signing response for the expected order", "TestStrictACMEChallengeAndFinalizeSemantics"},
		{"KEM", "FinalizePoPOrderContext", "ca/certificate",
			"complete an order bound to a KEM proof", "TestPoPRealACMEIssuance TestPoPCompositeKEMLifecycle"},
		{"MTC", "FinalizeMTCOrderContext", "certificate/issue-mtc",
			"submit the signed CSR once and recover a lost response using the receipt", "TestMTCRevocationCLI TestMTCMutationContext"},
		{"MTC-lifecycle", "FinalizeMTCLifecycleOrderWithLifetimeContext", "certificate/issue-mtc",
			"renew or rekey with the previous certificate and old-key proof", "TestCAStartsMTCFromConfigurationWithRealServices TestMTCMutationContext"},
	},
	"Certificate": {
		{"MTC", "FetchMTCBundleContext", "certificate/retrieve-mtc",
			"verify the standalone proof and exact recovered DER", "TestMTCRevocationCLI"},
	},
	"RevokeCert": {
		{"MTC", "RevokeMTCCertificateContext", "certificate/revoke-mtc",
			"verify standalone or relative proof, revoke the exact DER, check persistence and CRL after restart", "TestMTCRevocationCLI TestMTCMutationContext"},
		{"X509-holder", "RevokeCertificateWithCertificateKeyContext", "exception: SDK holder selects the certificate key instead of a saved account",
			"revoke an X.509 certificate with its private-key proof", "TestHandler_RevokeCert"},
	},
}

func (m *operationMatrix) acmeVariants(t *testing.T, binding, handler string, clients map[string]bool) {
	t.Helper()
	seen := make(map[string]bool)
	for _, variant := range acmeSpecializations[handler] {
		if seen[variant.name] {
			t.Errorf("duplicate variant %s/%s", handler, variant.name)
		}
		seen[variant.name] = true
		for _, method := range strings.Fields(variant.sdk) {
			if !clients[method] {
				t.Errorf("unknown %s method %s", handler, method)
			}
		}
		auth := "listener TLS and account JWS"
		if handler == "NewAccount" {
			auth = "listener TLS, JWK and optional EAB"
		}
		if variant.name == "X509-holder" {
			auth = "listener TLS and certificate-key JWS"
		}
		m.record(t, binding, "canonical ACME host /acme and /2.0/acme", auth,
			handler+"/"+variant.name, variant.sdk, variant.cli, variant.effect, variant.tests)
	}
}

// Verify the consumers themselves, not just the existence of SDK names.
func checkMTCActionCalls(t *testing.T, path string, file *ast.File) {
	t.Helper()
	var action, required string
	switch path {
	case "command/certificate/issue_mtc.go":
		action = "issueMTCAction"
		required = "NewACMEClientWithAccountKeyContext NewTrackedOrderContext FetchMTCOrderContext AuthorizeMTCOrderContext FinalizeMTCOrderContext FinalizeMTCLifecycleOrderWithLifetimeContext"
	case "command/certificate/retrieve_mtc.go":
		action = "retrieveMTCAction"
		required = "OpenACMEClientWithAccountKeyContext FetchMTCOrderContext FetchMTCBundleContext retrievePublicMTCBundle retrieveRelativeMTCBundle writeVerifiedMTCBundle"
	case "command/certificate/revoke_mtc.go":
		action = "revokeMTCAction"
		required = "verifiedMTCRevocationInput OpenACMEClientWithAccountKeyContext RevokeMTCCertificateContext"
	default:
		return
	}
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == action {
			assertConsumerCalls(t, fn, required)
			return
		}
	}
	t.Errorf("missing CLI action %s", action)
}
