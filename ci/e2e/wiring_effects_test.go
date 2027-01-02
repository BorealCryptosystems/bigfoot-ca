// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// Rows reference the exact action/flag sets checked by commandInputs.check.
// Each row also names a runnable scenario. The inventory is a test plan,
// not a claim that the referenced tests ran or a second product registry.
type operationMatrix struct {
	options map[string]string
	used    map[string]bool
	tests   map[string]bool
}

func newOperationMatrix(t *testing.T, tests map[string]bool) *operationMatrix {
	t.Helper()
	matrix := &operationMatrix{options: make(map[string]string), used: make(map[string]bool), tests: tests}
	data, err := os.ReadFile("testdata/cli-options.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		key, options, _ := strings.Cut(strings.TrimSpace(line), " ")
		if !slices.Contains(strings.Fields(options), "client-cert") && !slices.Contains(strings.Fields(options), "distribution-client-cert") {
			continue
		}
		action := commandPath(key)
		if _, found := matrix.options[action]; found {
			t.Errorf("duplicate action %s", action)
		}
		matrix.options[action] = options
	}
	return matrix
}

func commandPath(key string) string {
	pkg, fn, _ := strings.Cut(key, ".")
	fn, name, _ := strings.Cut(fn, "/")
	switch {
	case pkg == "ca/admin" && fn == "issuerAction":
		pkg += "/issuer"
	case pkg == "ca" && (strings.HasPrefix(fn, "issuer") || fn == "guidedAction"):
		pkg += "/issuer"
	case pkg == "ca" && (fn == "keysInspectCA" || fn == "keysCARevocation"):
		pkg += "/keys"
	case pkg == "ca/acme" && fn != "renewalInfo":
		pkg += "/" + fn
	case key == "ca.retrieveOrderAction/retrieve":
		pkg = "ca/acme/order"
	case key == "ca.revocationStatusAction/status":
		pkg = "ca/revocation"
	case pkg == "ca/policy/actions":
		pkg = "ca/policy"
	}
	return pkg + "/" + name
}

func (m *operationMatrix) record(t *testing.T, binding, listener, auth, business, goClient, commands, effect, scenario string) {
	t.Helper()
	for _, field := range []string{binding, listener, auth, business, goClient, commands, effect, scenario} {
		if field == "" || strings.ContainsAny(field, "\t\r\n") {
			t.Errorf("invalid operation for %s", binding)
			return
		}
	}
	for _, name := range strings.Fields(scenario) {
		if !m.tests[name] {
			t.Errorf("unknown scenario %s for %s", name, binding)
		}
	}
	if !strings.HasPrefix(commands, "exception:") {
		for _, cmd := range strings.Fields(commands) {
			if m.options[cmd] == "" {
				t.Errorf("no declared transport for %s (%s)", cmd, binding)
			}
			m.used[cmd] = true
		}
	}
	t.Logf("operation\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s", binding, listener, auth, business, goClient, commands, effect, scenario)
}

func (m *operationMatrix) reverse(t *testing.T) {
	var actions []string
	for cmd := range m.options {
		actions = append(actions, cmd)
	}
	slices.Sort(actions)
	for _, cmd := range actions {
		if !m.used[cmd] {
			t.Errorf("no mounted operation for %s", cmd)
		}
		t.Logf("options\t%s\t%s", cmd, m.options[cmd])
	}
}

var nativeActions = map[string]string{
	"ScopedCRL": "crl/inspect ca/revoke",
	"Version":   "exception: SDK negotiation before selecting a credential",
	"Health":    "ca/health", "Root": "ca/root", "Roots": "ca/roots", "RootsPEM": "ca/roots",
	"Intermediates": "ca/intermediates", "IntermediatesPEM": "ca/intermediates", "Federation": "ca/federation",
	"Provisioners": "ca/provisioner/list ca/token", "ProvisionerKey": "ca/provisioner/jwe-key ca/token",
	"CRL": "crl/inspect", "Sign": "ca/certificate ca/sign", "Renew": "ca/renew", "Rekey": "ca/rekey", "Revoke": "ca/revoke",
	"SSHSign": "ssh/certificate ssh/login ssh/proxycommand", "SSHRenew": "ssh/renew", "SSHRekey": "ssh/rekey", "SSHRevoke": "ssh/revoke",
	"SSHRoots": "ssh/config ssh/logout", "SSHFederation": "ssh/config", "SSHConfig": "ssh/config",
	"SSHCheckHost": "ssh/check-host", "SSHGetHosts": "ssh/hosts", "SSHBastion": "ssh/proxycommand",
}

var accountActions = map[string]string{
	"Directory": "ca/certificate certificate/issue-mtc", "NewNonce": "ca/acme/order/show certificate/issue-mtc",
	"NewAccount": "ca/certificate certificate/issue-mtc",
	"Account":    "ca/acme/account/show ca/acme/account/update ca/acme/account/deactivate",
	"KeyChange":  "ca/acme/account/rotate-key", "OrdersByAccount": "ca/acme/order/list",
	"Order":     "ca/acme/order/show ca/acme/order/retrieve",
	"NewOrder":  "ca/certificate ca/sign",
	"Authz":     "ca/acme/authorization/show ca/acme/authorization/deactivate",
	"Challenge": "ca/certificate ca/sign", "Finalize": "ca/certificate ca/sign",
	"Certificate": "ca/acme/order/retrieve", "MTCLandmarkCertificate": "certificate/retrieve-mtc",
	"RevokeCert": "ca/revoke", "RenewalInfo": "ca/acme/renewal-info",
}

func adminAction(name string) string {
	switch name {
	case `issuerPlans("plan")`:
		return "ca/issuer/plan"
	case `issuerPlans("read")`:
		return "ca/issuer/show"
	case `issuerPlans("import")`:
		return "ca/issuer/import"
	case `issuerPlans("apply")`:
		return "ca/issuer/apply"
	case "issuerPopulations":
		return strings.Join(populationCommands, " ")
	case "issuerCurrent":
		return "ca/admin/issuer/current"
	case "issuerChange(false)":
		return "ca/admin/issuer/validate"
	case "issuerChange(true)":
		return "ca/admin/issuer/activate"
	case "keyImpact":
		return "ca/admin/issuer/impacts"
	case "issuanceStatus":
		return "ca/admin/issuer/status"
	case "issueSLHProofAdminHandle":
		return "exception: request-bound SDK proof before an administrative request"
	case "getRevocationStatus":
		return "ca/revocation/status"
	case "GetProvisioner":
		return "ca/provisioner/update ca/provisioner/webhook/update"
	case "GetProvisioners":
		return "ca/provisioner/list"
	case "GetExternalAccountKeys":
		return "ca/acme/eab/list"
	case "GetAdmins":
		return "ca/admin/list"
	}
	op := ""
	for _, v := range []struct{ method, cmd string }{{"Get", "get"}, {"Create", "add"}, {"Delete", "remove"}, {"Update", "update"}} {
		if strings.HasPrefix(name, v.method) {
			op = v.cmd
			break
		}
	}
	switch {
	case strings.HasSuffix(name, "Policy"):
		switch op {
		case "get":
			return "ca/policy/view"
		case "remove":
			return "ca/policy/remove"
		case "add", "update":
			return "ca/policy/allow ca/policy/deny ca/policy/cn ca/policy/dns ca/policy/email ca/policy/ip ca/policy/principal ca/policy/uri"
		}
	case strings.HasSuffix(name, "Webhook"):
		return "ca/provisioner/webhook/" + op
	case strings.HasSuffix(name, "Provisioner"):
		return "ca/provisioner/" + op
	case strings.HasSuffix(name, "ExternalAccountKey"):
		return "ca/acme/eab/" + op
	case strings.HasSuffix(name, "Admin"):
		return "ca/admin/" + op
	}
	return ""
}

func (m *operationMatrix) endpoint(t *testing.T, binding, group, name string, ref operationEvidence) {
	listener, auth, cmd, test := "", "", "", ref.test
	switch group {
	case "api":
		listener = "classic API / and /1.0"
		if strings.HasPrefix(binding, "api/mtc_route.go ") {
			listener = "MTC API / and /1.0"
		}
		auth = "listener TLS policy, public resource"
		cmd = nativeActions[name]
		switch name {
		case "Sign", "SSHSign", "SSHRevoke", "Revoke":
			auth = "listener TLS and provisioner authorization or holder proof"
		case "Renew", "Rekey":
			auth = "authenticated certificate holder"
		case "SSHRenew", "SSHRekey":
			auth = "listener TLS and SSH proof of possession"
		}
		if strings.HasPrefix(name, "SSH") || name == "Sign" || name == "Revoke" || name == "Renew" || name == "Rekey" || name == "CRL" {
			test += " TestStrictTransportCLI"
		}
	case "acme":
		listener = "canonical ACME host /acme and /2.0/acme"
		auth = "listener TLS and account JWS"
		cmd = accountActions[name]
		switch name {
		case "NewAccount":
			auth = "listener TLS, JWK and optional EAB"
		case "RevokeCert":
			auth = "account JWS for X.509"
		case "NewNonce", "Directory", "RenewalInfo":
			auth = "listener TLS policy, protocol discovery"
		case "OrdersByAccount":
			if strings.Contains(binding, `"GET"`) {
				auth = "unsigned GET rejected"
				cmd = "exception: GET must fail, use signed POST-as-GET"
				ref.sdk = "no unsigned client"
			}
		}
	case "admin":
		listener = "enabled classic API /admin"
		auth = "listener TLS and scoped administrator"
		if name == "issueSLHProofAdminHandle" {
			auth = "SLH proof exchange, no mutation grant"
		}
		if name == "issuerPopulations" {
			// Keep one evidence row per action so each scenario remains a
			// complete go test JSON output event on all supported platforms.
			for _, command := range populationCommands {
				m.record(t, binding, listener, auth, name, ref.sdk, command, ref.use, test)
			}
			return
		}
		cmd = adminAction(name)
		if strings.HasSuffix(name, "Webhook") || name == "getRevocationStatus" {
			test += " TestStrictTransportCLI"
		}
	}
	if group == "acme" && name == "NewAccount" {
		name += "/native"
	} else if group == "acme" && len(acmeSpecializations[name]) > 0 {
		name += "/X509"
	}
	m.record(t, binding, listener, auth, name, ref.sdk, cmd, ref.use, test)
}
