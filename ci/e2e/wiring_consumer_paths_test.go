// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"go/token"
	"testing"
)

// Follow the MTC HTTP-01 branch, including the shared authorization
// dispatcher and the status read. Matching a name elsewhere in the same
// package does not attest to this call or its actual receiver and arguments.
func checkACMEConsumerPaths(t *testing.T, inputs *commandInputs) {
	t.Helper()
	const certificate = "cli/command/certificate."
	const utils = "cli/utils/cautils."
	for owner, calls := range map[string][]string{
		certificate + "mtcTrustAnchorsAction": {
			"view.Announcement(operation, time.Now().UTC())",
			"view.Current(operation, time.Now().UTC())",
		},
		certificate + "bootstrapMTCGeneration": {
			"(transport.GenerationUpdateClient{RPC: rpc, Store: state.GenerationStore}).Fetch(operation, approval, evidence)",
			"state.ApplyGeneration(operation, prepared, time.Now().UTC())",
		},
		"cli/command/ca.inventoryMTCAction": {
			`ca.InspectMTCInventory(ctxCall, cfg, now, ctx.Int("max-read-rows"), ctx.Int64("max-read-bytes"), ctx.Duration("timeout"))`,
		},
		certificate + "issueMTCAction": {
			"client.NewTrackedOrderContext(operation, payload)",
			"client.FetchMTCOrderContext(operation, order.ID, orderLimit)",
			"cautils.AuthorizeMTCOrderContext(operation, ctx, client, order)",
			"client.FinalizeMTCOrderContext(operation, order.FinalizeURL, csr)",
		},
		utils + "AuthorizeMTCOrderContext": {
			"authorizeIdentitiesContext(operation, ctx, ac, o, o.Identifiers, nil)",
		},
		utils + "authorizeIdentitiesContext": {
			"client.GetAuthzContext(operation, endpoint)",
			"selectIdentityChallenge(ctx, az)",
			"item.solve(operation, ctx, client)",
		},
		utils + "identityChallenge.solve": {
			"validateHTTPChallenge(operation, ctx, client, ch, item.name)",
		},
		utils + "validateHTTPChallenge": {
			"activateIdentity(operation, client, ch)",
		},
		utils + "activateIdentity": {
			"client.ValidateChallengeContext(operation, ch.URL)",
			"getChallengeStatusContext(operation, client, ch, 5*time.Second)",
		},
		utils + "getChallengeStatusContext": {
			"ac.GetChallengeContext(operation, ch.URL)",
		},
		certificate + "retrieveMTCAction": {
			"fetchMTCOrderBundle(operation, ctx, bundleLimit)",
		},
		certificate + "fetchMTCOrderBundle": {
			"client.FetchMTCOrderContext(operation, ctx.Args().Get(3), ctx.Int64(\"max-order-bytes\"))",
			"client.FetchMTCBundleContext(operation, order.CertificateURL, bundleLimit)",
		},
		certificate + "retrieveRelativeMTCBundle": {
			"client.FetchMTCBundleContext(operation, alternateURL, limit)",
		},
		certificate + "fetchPublicMTCAlternative": {
			"client.FetchMTCBundleContext(ctx, url, limit)",
		},
		certificate + "revokeMTCAction": {
			"client.RevokeMTCCertificateContext(operation, der, reason)",
		},
		utils + "authorizeKEMOrder": {
			"client.ValidateKEMChallengeContext(operation, ch, key, payload)",
		},
		utils + "completeKEMOrder": {
			"authorizeKEMOrder(operation, ctx, client, order, key, payload)",
			"client.FinalizePoPOrderContext(operation, order.FinalizeURL)",
		},
	} {
		body := inputs.symbols[owner].node
		for _, call := range calls {
			if !containsExactCall(body, call) {
				t.Errorf("%s missing expected call %s", owner, call)
			}
		}
	}
}

func containsExactCall(body ast.Node, want string) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && wireText(token.NewFileSet(), call) == want {
			found = true
		}
		return !found
	})
	return found
}

func TestACMEConsumerCallsAreScoped(t *testing.T) {
	_, source := fixtureAST(t, "package candidate\nfunc example(){ other.GetAuthzContext(operation, endpoint); client.GetAuthzContext(operation,wrong); client.ValidateChallengeContext(operation,ch.URL) }\nfunc unrelated(){client.GetAuthzContext(operation,endpoint)}")
	body := source.Decls[0].(*ast.FuncDecl).Body
	if containsExactCall(body, "client.GetAuthzContext(operation, endpoint)") ||
		!containsExactCall(body, "client.ValidateChallengeContext(operation, ch.URL)") {
		t.Fatal("call edge was not bound to the implementation, receiver and arguments")
	}
}
