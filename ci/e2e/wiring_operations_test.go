// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The checked-in bindings carry the concrete method, path and middleware.
// These keys add a consumer, observable result and a named test to each
// operation. Multiple bindings of a handler (aliases, HEAD and GET) share the
// contract. The test name is a reference, never an assertion that it ran.
type operationEvidence struct {
	sdk, use, test string
}

// Public resources are on the API listener at / and /1.0. The MTC role only
// mounts the read subset in RouteMTC. The retired-issuer filter can narrow it
// further. SSH and issuance require the classic role. See TestRetiredRoutes,
// TestRouteMTCExcludesClassicAndSSHOperations and TestStrictClientAuthOnBothListeners.
var apiEvidence = map[string]operationEvidence{
	"ScopedCRL":        {"CheckCRLPublicationWithContext", "exact registered distribution point, signed DER and publication evidence", "TestScopedHTTPDistribution TestRoutedPopulationCRL"},
	"Version":          {"VersionWithContext", "SDK discovery, version and client identity requirement", "TestCAHTTPSRouteSurfaces"},
	"Health":           {"HealthWithContext", "ca health, JSON readiness", "TestListenerContracts"},
	"Root":             {"RootWithContext", "ca root, match trust bootstrap digest", "TestListenerContracts"},
	"Roots":            {"RootsWithContext", "ca roots, authority trust bundle", "TestPublicRouteContracts"},
	"RootsPEM":         {"RootsBundleWithContext", "ca roots --pem, DER matches local anchor", "TestListenerContracts"},
	"Intermediates":    {"IntermediatesWithContext", "ca intermediates, verified chain", "TestPublicRouteContracts"},
	"IntermediatesPEM": {"IntermediatesWithContext", "ca intermediates --pem, verified chain", "TestPublicRouteContracts"},
	"Federation":       {"FederationWithContext", "ca federation, federated trust bundle", "TestPublicRouteContracts"},
	"Provisioners":     {"ProvisionersWithContext", "ca provisioner list, cursor and published profiles", "TestPublicRouteContracts"},
	"ProvisionerKey":   {"ProvisionerKeyWithContext", "ca provisioner jwe-key, encrypted key by kid", "TestPublicRouteContracts"},
	"CRL":              {"CRLWithContext", "X.509 clients, signed current CRL also available over configured HTTP", "TestListenerContracts"},
	"Sign":             {"SignWithContext", "ca certificate/sign, provisioner grant to CAS and stored chain", "TestClassicCAAndCLI TestRoutedPopulationLifecycle TestRoutedPopulationCLI TestRoutedPopulationSchedule TestRoutedPopulationIncident"},
	"Renew":            {"RenewWithContext", "ca renew, authenticated prior identity to new serial", "TestClassicCAAndCLI"},
	"Rekey":            {"RekeyWithContext", "ca rekey, authenticated prior identity to new SPKI", "TestClassicCAAndCLI"},
	"Revoke":           {"RevokeWithContext", "ca revoke, scoped authorization to durable revocation and renewal denial", "TestClassicCAAndCLI"},
	"SSHSign":          {"SSHSignWithContext", "ssh certificate, authorized SSH signer", "Test_SSHSign"},
	"SSHRenew":         {"SSHRenewWithContext", "ssh renew, SSH PoP to renewed certificate", "TestPublicRouteContracts"},
	"SSHRekey":         {"SSHRekeyWithContext", "ssh rekey, SSH PoP to replacement key", "TestPublicRouteContracts"},
	"SSHRevoke":        {"SSHRevokeWithContext", "ssh revoke, authenticated serial to revocation store", "TestPublicRouteContracts"},
	"SSHRoots":         {"SSHRootsWithContext", "ssh config, verify SSH keys", "Test_SSHRoots"},
	"SSHFederation":    {"SSHFederationWithContext", "SSH clients, federated SSH keys", "Test_SSHFederation"},
	"SSHConfig":        {"SSHConfigWithContext", "ssh config, typed templates", "Test_SSHConfig"},
	"SSHCheckHost":     {"SSHCheckHostWithContext", "ssh check-host, host registration confirmation", "Test_SSHCheckHost"},
	"SSHGetHosts":      {"SSHGetHostsWithContext", "ssh hosts, authorized host list", "Test_SSHGetHosts"},
	"SSHBastion":       {"SSHBastionWithContext", "ssh proxycommand, selected bastion", "Test_SSHBastion"},
}

// Both ACME prefixes use the configured ACME Host on a separate listener.
// The HTTP registry fixes the JWS key selection and POST-as-GET middleware.
// Ownership is enforced in the account, order and authorization stores.
var acmeEvidence = map[string]operationEvidence{
	"Directory":              {"GetDirectory", "protocol discovery, canonical origin and links", "TestListenerContracts"},
	"NewNonce":               {"GetNonceContext", "protocol client, fresh Replay-Nonce and empty HEAD", "TestListenerContracts"},
	"NewAccount":             {"NewACMEClientWithAccountKeyContext", "JWK registration or recovery, account Location", "TestHandler_NewAccount"},
	"Account":                {"GetGenericACMEAccountContext UpdateGenericACMEAccountContext DeactivateGenericACMEAccountContext", "ca acme account, contacts and status", "TestHandler_GetOrUpdateAccount"},
	"KeyChange":              {"RotateAccountKeyWithKeyContext", "ca acme account rotate-key, nested JWS and new account key", "TestKeyChangeHandlerBBolt"},
	"OrdersByAccount":        {"GetAccountOrdersContext", "ca acme order list, signed pagination only, GET refused", "TestAccountOrdersPageLinkAndRefusals"},
	"Order":                  {"ReadManagedOrderContext", "ca acme order show, selected order and links", "TestHandler_GetOrder"},
	"NewOrder":               {"NewOrderContext", "ACME issuance, order store and authorization links", "TestHandler_NewOrder TestRoutedPopulationACME"},
	"Authz":                  {"GetGenericAuthorizationContext DeactivateGenericAuthorizationContext", "ca acme authorization, identifier and authorization state", "TestHandler_GetAuthorization"},
	"Challenge":              {"GetChallengeContext ValidateChallengeContext ValidateWithPayloadContext", "X.509 validation and challenge state", "TestHandler_GetChallenge"},
	"Finalize":               {"FinalizeOrderContext", "X.509 authorized CSR and certificate link", "TestHandler_FinalizeOrder"},
	"Certificate":            {"GetCertificateContext GetSignedCertificateChainContext", "ca acme order retrieve, validated X.509 certificate chain", "TestHandler_GetCertificate"},
	"MTCLandmarkCertificate": {"FetchMTCBundleContext", "certificate retrieve-mtc, alternate presentation of same issuance", "TestCAStartsMTCSQLFromConfigurationWithRealServices"},
	"RevokeCert":             {"RevokeCertificateWithAccountKeyContext", "account key, durable X.509 revocation", "TestHandler_RevokeCert"},
	"RenewalInfo":            {"GetRenewalInfo", "ca acme renewal-info, suggested window for selected certificate", "TestACMEClientGetRenewalInfo"},
}

// /admin requires the classic API listener and an enabled administrative
// database. Inventory bindings include each writer, scope and EAB guard.
func adminEvidence() map[string]operationEvidence {
	m := map[string]operationEvidence{
		`issuerPlans("plan")`:      {"CreateIssuerPlanWithContext", "plan an authorized plan using only public references", "TestIssuerGuidedCLI"},
		`issuerPlans("read")`:      {"GetIssuerPlanWithContext", "read an authorized plan using only public references", "TestIssuerGuidedCLI"},
		`issuerPlans("import")`:    {"ImportIssuerPlanWithContext", "import an authorized plan using only public references", "TestIssuerGuidedCLI"},
		`issuerPlans("apply")`:     {"ApplyIssuerPlanWithContext", "apply an authorized plan using only public references", "TestIssuerGuidedCLI"},
		"issuerPopulations":        {"PopulationWithContext", "inspect population exposure and apply an explicitly approved proposal", "TestPopulationAdministration TestPopulationAdministrationCLI"},
		"issuerCurrent":            {"GetIssuerRevisionWithContext", "exact revision, public issuer paths and enrollment directions", "TestIssuerAdminSDK TestIssuerLargeAdministrationCLI TestIssuerLargePolicyDocument"},
		"issuerChange(false)":      {"ValidateIssuerRevisionWithContext", "validate the exact staged candidate without activation", "TestIssuerPendingRevisionSDK"},
		"issuerChange(true)":       {"ActivateIssuerRevisionWithContext", "activate the exact staged candidate and retain uncertain outcomes", "TestIssuerPendingRevisionCLI"},
		"keyImpact":                {"GetKeyImpactsWithContext", "one authorized impact page and explicit cursor", "TestIssuerAdminSDK"},
		"issuanceStatus":           {"GetIssuanceStatusWithContext", "bound issuance state, revocation and CRL coverage", "TestIssuerAdminCLI"},
		"issueSLHProofAdminHandle": {"exchangeHandleAndSend", "SLH admin transport, request-bound proof handle", "TestSLHAdminProofRouteInventory"},
		"getRevocationStatus":      {"RevocationStatus", "ca revocation status, authority, issuer, serial and CRL state", "TestRevocationStatusRejectsContradictoryResponse"},
		"GetAdmins":                {"GetAdminsPaginate", "ca admin list, paginated administrators", "TestHandler_GetAdmins"},
		"GetProvisioners":          {"GetProvisionersPaginate", "administrative SDK, paginated provisioner configuration", "TestHandler_GetProvisioners"},
		"GetExternalAccountKeys":   {"GetExternalAccountKeysPaginate", "ca acme eab list, scoped EAB pages", "TestHandler_GetExternalAccountKeys"},
		"CreateExternalAccountKey": {"CreateExternalAccountKey", "ca acme eab add, stored EAB record", "TestHandler_CreateExternalAccountKey"},
		"DeleteExternalAccountKey": {"RemoveExternalAccountKey", "ca acme eab remove, deletion acknowledgement", "TestHandler_DeleteExternalAccountKey"},
	}
	for _, resource := range []string{"Admin", "Provisioner", "AuthorityPolicy", "ProvisionerPolicy", "ACMEAccountPolicy", "ProvisionerWebhook"} {
		for _, op := range []string{"Get", "Create", "Update", "Delete"} {
			if resource == "ProvisionerWebhook" && op == "Get" {
				continue
			}
			handler := op + resource
			sdk := strings.Replace(handler, "ACMEAccountPolicy", "ACMEPolicy", 1)
			test := "TestHandler_"
			switch {
			case strings.HasSuffix(resource, "Policy"):
				test = "TestPolicyAdminResponder_"
			case resource == "ProvisionerWebhook":
				test = "TestWebhookAdminResponder_"
			}
			if op == "Delete" && resource != "ProvisionerWebhook" {
				sdk = "Remove" + strings.TrimPrefix(sdk, "Delete")
			}
			if handler == "GetAdmin" {
				sdk = "GetAdminWithContext"
			}
			m[handler] = operationEvidence{sdk, "admin SDK: " + op + " scoped " + resource + " in AdminDB", test + handler}
		}
	}
	return m
}

// Bind references to declarations. Never execute source, use network access
// or infer a pass for a scenario merely because its test is present.
func operationTests(t *testing.T) map[string]bool {
	t.Helper()
	tests := make(map[string]bool)
	for _, pkg := range []string{".", "../../certificates/api", "../../certificates/acme/api", "../../certificates/authority/admin/api", "../../certificates/ca", "../../certificates/mtc/transport", "../../certificates/ra", "../../certificates/scep/api"} {
		entries, err := os.ReadDir(pkg)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(pkg, entry.Name()), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range file.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
					tests[fn.Name.Name] = true
					if strings.HasPrefix(fn.Name.Name, "Test") {
						t.Logf("scenario\t%s\t%s", fn.Name.Name, filepath.ToSlash(pkg))
					}
				}
			}
		}
	}
	return tests
}

func checkOperations(t *testing.T, routes []string, sdk map[string]bool) {
	t.Helper()
	tests := operationTests(t)
	matrix := newOperationMatrix(t, tests)
	groups := map[string]map[string]operationEvidence{"api": apiEvidence, "acme": acmeEvidence, "admin": adminEvidence()}
	covered := make(map[string]bool)
	for _, route := range routes {
		var group, name string
		switch {
		case strings.HasPrefix(route, "api/"):
			group = "api"
		case strings.HasPrefix(route, "authority/admin/api/"):
			group = "admin"
		case strings.HasPrefix(route, "acme/api/"):
			group = "acme"
			_, suffix, _ := strings.Cut(route, "getPath(acme.")
			name, _, _ = strings.Cut(suffix, "LinkType")
		default:
			matrix.protocol(t, route)
			continue
		}
		if group != "acme" {
			name = operationHandler(route)
		}
		if _, ok := groups[group][name]; !ok {
			t.Errorf("missing reviewed consumer for %s", route)
		}
		matrix.endpoint(t, route, group, name, groups[group][name])
		if group == "acme" {
			matrix.acmeVariants(t, route, name, sdk)
		}
		covered[group+"."+name] = true
	}
	matrix.direct(t)
	matrix.reverse(t)
	for group, ops := range groups {
		for key, ref := range ops {
			id := group + "." + key
			scenarios := strings.Fields(ref.test)
			checked := len(scenarios) > 0
			for _, scenario := range scenarios {
				checked = checked && tests[scenario]
			}
			if !covered[id] || ref.use == "" || ref.sdk == "" || !checked {
				t.Errorf("%s missing route, consumer or test %s", id, ref.test)
			}
			for _, name := range strings.Fields(ref.sdk) {
				if !sdk[name] {
					t.Errorf("%s missing Go client %s", id, name)
				}
			}
		}
	}
}
