// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"go/token"
	"strings"
	"testing"
)

var mtcHandlerPrefixes = map[string]string{
	"newGuardHandler":        "/internal/mtc/guard",
	"newMirrorHandler":       "/internal/mtc/mirror",
	"newFencedGuardHandler":  "/internal/mtc/v2/guard",
	"newFencedMirrorHandler": "/internal/mtc/v2/mirror",
}

// These four factories are checked independently against their call sites.
// Resolve only the reviewed prefix parameter, never arbitrary identifiers.
func rpcScopedPath(x ast.Expr, prefix string) string {
	if id, ok := x.(*ast.Ident); ok && id.Name == "prefix" {
		return prefix
	}
	if b, ok := x.(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return rpcScopedPath(b.X, prefix) + rpcScopedPath(b.Y, prefix)
	}
	return rpcPath(x)
}

func rpcClientPaths(x ast.Expr, receiver string) []string {
	call, ok := x.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		if path := rpcPath(x); strings.HasPrefix(path, "/internal/mtc/") {
			return []string{path}
		}
		return nil
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "path" && sel.Sel.Name != "fencedPath") {
		return nil
	}
	role := ""
	switch receiver {
	case "GuardClient":
		role = "guard"
	case "MirrorClient":
		role = "mirror"
	case "PublicDistribution":
		if wireText(token.NewFileSet(), sel.X) == "p.Source.Mirror" {
			role = "mirror"
		}
	}
	if role == "" {
		return nil
	}
	operation := stringValue(call.Args[0])
	if operation == "" {
		return nil
	}
	prefix := "/internal/mtc/"
	if sel.Sel.Name == "fencedPath" {
		prefix += "v2/"
	}
	prefix += role
	return []string{prefix + "/" + operation, prefix + "/{logNumber}/" + operation}
}

func mtcFamilyRPCContracts() map[string]struct{ effect, caller string } {
	contracts := make(map[string]struct{ effect, caller string })
	for key, value := range rpcContracts {
		for _, prefix := range mtcHandlerPrefixes {
			if strings.Contains(key, " "+prefix+"/") {
				contracts[strings.Replace(key, " "+prefix+"/", " "+prefix+"/{logNumber}/", 1)] = value
			}
		}
	}
	return contracts
}

func TestMTCParameterizedPaths(t *testing.T) {
	fs, file := fixtureAST(t, `package p
 func f(){ c.path("lookup"); c.fencedPath("effect"); c.unknown("effect") }`)
	_ = fs
	body := file.Decls[0].(*ast.FuncDecl).Body.List
	for i, want := range [][]string{
		{"/internal/mtc/guard/lookup", "/internal/mtc/guard/{logNumber}/lookup"},
		{"/internal/mtc/v2/guard/effect", "/internal/mtc/v2/guard/{logNumber}/effect"}, nil,
	} {
		paths := rpcClientPaths(body[i].(*ast.ExprStmt).X, "GuardClient")
		if strings.Join(paths, "|") != strings.Join(want, "|") {
			t.Fatalf("path %d: %v", i, paths)
		}
	}
	if paths := rpcClientPaths(body[0].(*ast.ExprStmt).X, "UnknownClient"); len(paths) != 0 {
		t.Fatal("unknown client accepted")
	}
}

// Require both variants to be wired into the parameterized handlers. The
// argument is inspected at the factory boundary, not inferred from its name.
func (r rpcInventory) collectFactory(call *ast.CallExpr) {
	id, ok := call.Fun.(*ast.Ident)
	if !ok || mtcHandlerPrefixes[id.Name] == "" || len(call.Args) < 4 {
		return
	}
	r.factories[id.Name+" "+stringValue(call.Args[3])] = true
}

func (r rpcInventory) checkFactories(t *testing.T) {
	for name, prefix := range mtcHandlerPrefixes {
		for _, p := range []string{prefix, prefix + "/{logNumber}"} {
			if !r.factories[name+" "+p] {
				t.Errorf("missing concrete RPC factory %s %s", name, p)
			}
		}
	}
}
