// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"go/parser"
	"strings"
	"testing"
)

// Bind protocol-only endpoints to their intended peers. Router composition
// calls are covered by checkDirectHandlers, not counted as extra operations.
func (m *operationMatrix) protocol(t *testing.T, route string) {
	t.Helper()
	switch {
	case strings.HasPrefix(route, "ca/ca.go Init ") && strings.Contains(route, ".Route("),
		strings.HasPrefix(route, "ca/mtc_role.go "):
		return
	case strings.HasPrefix(route, "ca/ca.go Init insecureMux.Get("):
		if operationHandler(route) == "ScopedCRL" {
			m.record(t, route, "HTTP / and /1.0", "anonymous", "ScopedCRL", "CheckCRLPublicationWithContext", "crl/inspect ca/revoke", "DER selected by the exact registered scope URL", "TestScopedHTTPDistribution")
			return
		}
		m.record(t, route, "HTTP / and /1.0", "anonymous", "CRL", "signed CRL consumer", "exception: distribution point for certificate clients", "current issuer-signed DER", "TestListenerContracts")
	case strings.HasPrefix(route, "ca/ca.go Init apiMux.Method("):
		effect := ""
		switch {
		case strings.Contains(route, "ra.ReadPath"):
			effect = "GET /1.0/ra/operations: owner and digest bound receipt, optional CRL observation"
		case strings.Contains(route, "ra.SignPath"):
			effect = "POST /1.0/ra/sign: reserve and issue once, recover exact chain"
		case strings.Contains(route, "ra.RevokePath"):
			effect = "POST /1.0/ra/revoke: reserve and record revocation, observe publication"
		}
		m.record(t, route, "classic API, RA enabled", "RA mTLS grant, provisioner token on mutation", "Service.handle", "RA HTTP protocol", "exception: independent RA owns the durable intent", effect, "TestRAOperations")
	case strings.HasPrefix(route, "scep/api/"):
		op := "PKIOperation"
		if strings.Contains(route, "http.MethodGet") {
			op = "GetCACert, GetCACaps or PKIOperation"
		}
		m.record(t, route, "/scep API or allowed HTTP", "provisioner and SCEP message policy", "lookupProvisioner, "+op, "SCEP protocol", "exception: enrollment by SCEP devices", "capabilities, CA chain, signed reply or protocol failure", "TestSCEPRequestFailures TestSCEPRequestSizeBoundary")
	case strings.HasPrefix(route, "internal/metrix/"):
		m.record(t, route, "metrics listener", "operator network policy", "promhttp.HandlerFor", "Prometheus HTTP", "exception: scrape target", "metric samples", "TestListenerContracts")
	case strings.HasPrefix(route, "mtc/transport/c2sp_monitor.go "):
		operation := ""
		for fragment, fn := range map[string]string{
			"/add-checkpoint": "handleAddCheckpoint", "/add-entries": "handleAddEntries", "/sign-subtree": "handleSignSubtree",
			"/checkpoint": "checkpoint", "/tile/": "tile",
		} {
			if strings.Contains(route, fragment) {
				operation = fn
			}
		}
		m.record(t, route, "C2SP mirror / or /{log-hash}", "mirror mTLS and role admission", operation, "C2SP protocol", "exception: log producer or monitor", "checkpoint, entry or subtree result, or verified tile bytes", "TestC2SPMirrorOverMutualTLS")
	case strings.HasPrefix(route, "mtc/transport/"):
		_, suffix, _ := strings.Cut(route, `HandleFunc("`)
		key, _, _ := strings.Cut(suffix, `"`)
		if strings.Contains(route, "localRefreshPath") {
			key = "POST /internal/mtc/mirror/public/refresh"
		}
		if parts := strings.SplitN(route, " ", 3); len(parts) == 3 {
			if prefix := mtcHandlerPrefixes[parts[1]]; prefix != "" {
				expr, err := parser.ParseExpr(strings.ReplaceAll(parts[2], "<handler>", "handler"))
				if err != nil {
					t.Fatal(err)
				}
				key = rpcScopedPath(expr.(*ast.CallExpr).Args[0], prefix)
				m.privateRPC(t, strings.Replace(key, prefix+"/", prefix+"/{logNumber}/", 1), route+" [family]")
			}
		}
		m.privateRPC(t, key, route)
	default:
		t.Errorf("unclassified mounted operation %s", route)
	}
}

func (m *operationMatrix) privateRPC(t *testing.T, key, route string) {
	rpc, ok := rpcContract(key)
	if !ok {
		t.Errorf("unclassified private RPC %s", key)
		return
	}
	test := "TestMTCInternalRPCBoundaries"
	switch {
	case strings.Contains(key, "/trust/"):
		test = "TestPrivateTrustUpdateOverMutualTLS"
	case strings.Contains(key, "/v2/"):
		test += " TestCAStartsMTCSQLFromConfigurationWithRealServices"
	default:
		test += " TestCAStartsMTCFromConfigurationWithRealServices"
	}
	m.record(t, route, "MTC internal RPC", "mTLS, authorized principal", rpc.effect, rpc.caller, "exception: private service RPC", rpc.effect+" result decoded by "+rpc.caller, test)
}

func (m *operationMatrix) direct(t *testing.T) {
	m.record(t, "GET /livez", "API and ACME only", "listener policy", "writeListenerLiveness", "HTTP probe", "exception: supervision", "liveness without private state", "TestListenerContracts")
	const trust = "GET /internal/mtc/trust/state"
	m.privateRPC(t, trust, trust)
	m.record(t, trust+" [generation]", "configured MTC private distribution", "approved mTLS reader and service SPKI", "GenerationStore.PublicationSnapshot", "GenerationUpdateClient.Fetch", "certificate/bootstrap-mtc-trust", "validated prepared generation, installed explicitly", "TestMTCConfiguredGenerationUpdate TestMTCSingleConfiguredGenerationUpdate TestMTCSharedGenerationAndInventory")
	for _, item := range []struct {
		file, listener, auth string
		resources            []string
	}{
		{"distribution.go", "private distribution", "distribution mTLS", []string{"checkpoint", "landmarks", "tile/"}},
		{"distribution_live.go", "live private distribution", "distribution mTLS", []string{"checkpoint", "landmarks", "tile/"}},
		{"public_distribution.go", "public distribution", "public TLS", []string{"checkpoint", "landmarks", "tile/", "ldp"}},
		{"public_mirror.go", "public mirror", "public TLS", []string{"checkpoint", "tile/"}},
	} {
		for _, resource := range item.resources {
			cmd := "certificate/retrieve-mtc"
			test := "TestCAStartsMTCFromConfigurationWithRealServices"
			if strings.HasPrefix(item.file, "public_") {
				test = "TestPublicClientPinsPrefixAndRequiresServerTrust"
			}
			if resource == "ldp" || item.file == "public_mirror.go" {
				cmd = "exception: public distribution client or monitor"
			}
			m.record(t, "GET "+resource, item.listener, item.auth, item.file+" handler", "MTC distribution protocol", cmd, "bounded "+resource+" payload under selected trust policy", test)
		}
	}
}
