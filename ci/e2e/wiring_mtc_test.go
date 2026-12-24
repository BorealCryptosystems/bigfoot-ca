// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"go/token"
	"strings"
	"testing"
)

// These are private RPCs. The CA, guard and mirror are the intended clients.
// Do not create public CLI commands for them. TestMTCInternalRPCBoundaries
// covers principal and version refusals, TestCAStartsMTCFromConfigurationWithRealServices
// and TestCAStartsMTCSQLFromConfigurationWithRealServices exercise the services.
var rpcContracts = map[string]struct{ effect, caller string }{
	"GET /internal/mtc/guard/latest":                 {"store.Latest", "Latest"},
	"POST /internal/mtc/guard/lookup":                {"store.Lookup", "Lookup"},
	"POST /internal/mtc/guard/reserve":               {"store.Reserve", "Reserve"},
	"POST /internal/mtc/guard/confirm":               {"store.Confirm", "Confirm"},
	"GET /internal/mtc/mirror/state":                 {"replica.State", "State"},
	"GET /internal/mtc/mirror/latest":                {"replica.LatestSignature", "LatestSignature"},
	"POST /internal/mtc/mirror/apply":                {"replica.Apply", "Apply"},
	"POST /internal/mtc/mirror/subtree":              {"replica.SignSubtree", "SignSubtree"},
	"POST /internal/mtc/mirror/public/refresh":       {"replica.RefreshLocalCheckpoint", "promoteLocal"},
	"GET /internal/mtc/v2/guard/latest":              {"store.Latest", "LatestFenced"},
	"POST /internal/mtc/v2/guard/lookup":             {"store.Lookup", "LookupFenced"},
	"POST /internal/mtc/v2/guard/reserve":            {"store.ReserveFenced", "ReserveFenced"},
	"POST /internal/mtc/v2/guard/confirm":            {"store.ConfirmFenced", "ConfirmFenced"},
	"POST /internal/mtc/v2/guard/effect":             {"store.LookupEffect", "LookupFencedEffect"},
	"GET /internal/mtc/v2/mirror/state":              {"replica.State", "StateFenced"},
	"GET /internal/mtc/v2/mirror/latest":             {"replica.LatestSignature", "LatestSignatureFenced"},
	"POST /internal/mtc/v2/mirror/apply":             {"replica.ApplyFenced", "ApplyFenced"},
	"POST /internal/mtc/v2/mirror/subtree":           {"replica.SignSubtreeFenced", "SignSubtreeFenced"},
	"POST /internal/mtc/v2/mirror/effect":            {"replica.LookupEffect", "LookupFencedEffect"},
	"POST /internal/mtc/v2/mirror/verify-checkpoint": {"replica.VerifyPublicCandidate", "VerifyCandidateFenced"},
	"GET /internal/mtc/v2/mirror/public/current":     {"replica.PublicSnapshot", "PromotePublicFenced"},
	"POST /internal/mtc/v2/mirror/public/refresh":    {"replica.RefreshPublicCheckpoint", "refreshSignature"},
	"POST /internal/mtc/v2/mirror/public/promote":    {"public[0].PromoteFenced", "PromotePublicFenced"},
	"POST /internal/mtc/v2/mirror/public/restore":    {"public[0].restoreFenced", "restorePublicFenced"},
	"GET /internal/mtc/trust/state":                  {"store.Snapshot", "Fetch"},
}

type rpcInventory struct {
	handlers map[string]string
	clients  map[string]string
}

func rpcPath(x ast.Expr) string {
	if v, ok := x.(*ast.Ident); ok && v.Name == "localRefreshPath" {
		return "/internal/mtc/mirror/public/refresh"
	}
	if b, ok := x.(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return rpcPath(b.X) + rpcPath(b.Y)
	}
	return stringValue(x)
}

func (r rpcInventory) collect(t *testing.T, fs *token.FileSet, owner string, call *ast.CallExpr) {
	t.Helper()
	target, ok := call.Fun.(*ast.SelectorExpr)
	if len(call.Args) == 2 && ok && target.Sel.Name == "HandleFunc" {
		name := rpcPath(call.Args[0])
		if strings.Contains(name, " /internal/mtc/") {
			r.handlers[name] = wireText(fs, call.Args[1])
		}
		return
	}
	if len(call.Args) < 3 {
		return
	}
	path := rpcPath(call.Args[2])
	if !strings.HasPrefix(path, "/internal/mtc/") {
		return
	}
	verb := wireText(fs, call.Args[1])
	fun := wireText(fs, call.Fun)
	switch {
	case fun == "lookupFencedEffect":
		verb = "POST"
	case strings.HasSuffix(fun, ".RPC.call") && len(call.Args) == 5:
		verb = strings.ToUpper(strings.TrimPrefix(verb, "http.Method"))
		if wireText(fs, call.Args[0]) != "ctx" || !strings.HasPrefix(wireText(fs, call.Args[4]), "&") {
			t.Errorf("%s does not forward context or decode %s", owner, path)
		}
	default:
		t.Errorf("unrecognized private RPC dispatch %s in %s", fun, owner)
		return
	}
	key := verb + " " + path
	if _, ok := rpcContracts[key]; !ok {
		t.Errorf("unknown RPC target %s in %s", key, owner)
	}
	r.clients[key] = owner
}

func (r rpcInventory) check(t *testing.T, manual map[string]string) {
	t.Helper()
	r.handlers["GET /internal/mtc/trust/state"] = manual["mtc/transport/trust_update.go NewPrivateTrustUpdateHandler"]
	for name := range r.handlers {
		if _, ok := rpcContracts[name]; !ok {
			t.Errorf("private route without a client contract: %s", name)
		}
	}
	for name, want := range rpcContracts {
		code := r.handlers[name]
		if !strings.Contains(code, want.effect+"(") || !strings.Contains(code, ".enter(w, r)") ||
			!(strings.Contains(code, "writeJSON(") || strings.Contains(code, "writeFencedJSON(")) {
			t.Errorf("%s no longer checks admission, calls %s and writes a result", name, want.effect)
		}
		if got := r.clients[name]; got != want.caller {
			t.Errorf("%s client %q, expected %s", name, got, want.caller)
		}
	}
}
