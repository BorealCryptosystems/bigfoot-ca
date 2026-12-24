// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These are reviewed attachments to listeners, including the middleware and
// symbolic ACME path builders. Compare actual calls instead of a route count.
// New entries require a reviewed consumer and a positive or refusal scenario.
func TestHTTPBindings(t *testing.T) {
	routes, flags, reads := wireInventory(t)
	data, err := os.ReadFile("testdata/http-bindings.txt")
	if err != nil {
		t.Fatal(err)
	}
	expected := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(data), "\r", "")), "\n")
	for _, item := range expected {
		if !slices.Contains(routes, item) {
			t.Errorf("registered operation no longer matches contract: %s", item)
		}
	}
	for _, item := range routes {
		if !slices.Contains(expected, item) {
			t.Errorf("unreviewed route, listener or handler: %s", item)
		}
	}
	if len(routes) != len(expected) {
		t.Error("route multiplicity changed")
	}
	if !reads["force"] {
		t.Error("force alias has no consumer")
	}
	for _, flag := range strings.Fields("client-cert client-key client-key-password-file expected-eku authorization-file order-file new-account-file acme-challenge root ca-root kem-enrollment retrieve-order previous-certificate order-json check-crl target-chain signature-policy kem-policy disable-kem disable-signature-policy") {
		if !flags[flag] || !reads[flag] {
			t.Errorf("--%s registration=%v consumed=%v", flag, flags[flag], reads[flag])
		}
	}
	for flag := range flags {
		if !reads[flag] {
			t.Errorf("option with no consumer: --%s", flag)
		}
	}
}

func wireInventory(t *testing.T) ([]string, map[string]bool, map[string]bool) {
	t.Helper()
	// Require the return consumers as well as the dispatch call. A handler
	// returning HTTP 200 alone cannot establish a usable client result.
	decoders := map[string]string{
		"GetAdminWithContext":              "readProtoJSON",
		"RevokeWithContext":                "readJSON",
		"RekeyWithContext":                 "readJSON",
		"RenewWithTokenAndContext":         "readJSON",
		"signWithLimit":                    "ReadAll Unmarshal",
		"caBundle":                         "readLimitedClientBody",
		"GetAccountOrdersContext":          "getAccountOrdersPaginated",
		"ReadManagedOrderContext":          "ValidateAccountResource GetOrderContext",
		"GetGenericACMEAccountContext":     "parseGenericAccountResponse",
		"GetGenericAuthorizationContext":   "readGenericAuthorization",
		"GetSignedCertificateChainContext": "validateResourceURL decodeSLHACMEChain",
		"GetRenewalInfo":                   "ARIIdentifier readLimitedClientBody Unmarshal",
	}
	var routes []string
	flags := make(map[string]bool)
	reads := make(map[string]bool)
	for _, base := range []string{"certificates", "cli", "cli-utils"} {
		root := filepath.Join("..", "..", base)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "vendor", "testdata", ".git":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			files := token.NewFileSet()
			source, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			if base == "cli" && rel == "command/ca/lifecycle_slh_daemon.go" {
				// The scheduler passes the name through two helpers, so a direct
				// lookup of a literal in the CLI context would miss this option.
				calls := map[string]string{
					"slhRekeyDaemon":    "slhDaemonSchedule(ctx, certPath, \"rekey-period\", maxBytes)",
					"slhDaemonSchedule": "slhDaemonDuration(ctx, periodFlag)",
					"slhDaemonDuration": "ctx.String(flagName)",
				}
				for _, decl := range source.Decls {
					if fn, ok := decl.(*ast.FuncDecl); ok {
						if expr, ok := calls[fn.Name.Name]; ok && strings.Contains(wireText(files, fn), expr) {
							delete(calls, fn.Name.Name)
						}
					}
				}
				if len(calls) == 0 {
					reads["rekey-period"] = true
				}
			}
			for _, decl := range source.Decls {
				if base == "cli" && rel == "utils/slh_proof_policy.go" {
					if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "SLHProofPolicy" && !strings.Contains(wireText(files, fn), "ctx.Int64(limit.flag)") {
						t.Error("SLH proof limits no longer read")
					}
				}

				name := "package"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					name = fn.Name.Name
					if base == "certificates" && filepath.ToSlash(filepath.Dir(rel)) == "ca" {
						if required, ok := decoders[name]; ok {
							assertConsumerCalls(t, fn, required)
							delete(decoders, name)
						}
						if slices.Contains([]string{"SignWithContext", "RenewWithContext", "RenewWithTokenAndContext", "RekeyWithContext", "RevokeWithContext", "signWithLimit", "SSHSignWithContext", "SSHRevokeWithContext", "SSHRekeyWithContext", "SSHRenewWithContext"}, name) && strings.Contains(wireText(files, fn), ".retryOnError(") {
							t.Errorf("unexpected retry of %s", name)
						}
					}
				}
				ast.Inspect(decl, func(node ast.Node) bool {
					if base != "certificates" {
						collectFlags(rel, node, flags, reads)
					} else if call, ok := node.(*ast.CallExpr); ok {
						if line := mountCall(files, call); line != "" {
							routes = append(routes, fmt.Sprintf("%s %s %s", rel, name, line))
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name := range decoders {
		t.Errorf("missing return consumer %s", name)
	}
	slices.Sort(routes)
	return routes, flags, reads
}

func wireText(files *token.FileSet, node ast.Node) string {
	var b bytes.Buffer
	if err := printer.Fprint(&b, files, node); err != nil {
		panic(err)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func mountCall(files *token.FileSet, call *ast.CallExpr) string {
	fn, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	receiver := wireText(files, fn.X)
	switch fn.Sel.Name {
	case "MethodFunc", "Mount", "HandleFunc", "Route", "Handle":
	case "Method", "Post", "Put", "Patch", "Delete", "Get", "Head", "Options":
		if len(call.Args) < 2 || !(strings.HasSuffix(strings.ToLower(receiver), "mux") || receiver == "r" || receiver == "router" || receiver == "http") {
			return ""
		}
		if fn.Sel.Name != "Method" && !strings.HasPrefix(wireText(files, call.Args[0]), "\"/") {
			return ""
		}
	default:
		return ""
	}
	var names []string
	for _, arg := range call.Args {
		if _, ok := arg.(*ast.FuncLit); ok {
			names = append(names, "<handler>")
		} else {
			names = append(names, wireText(files, arg))
		}
	}
	return wireText(files, fn) + "(" + strings.Join(names, ", ") + ")"
}

func flagText(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	text, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	name, alias, multiple := strings.Cut(text, ",")
	if multiple && len(name) == 1 {
		name = alias
	}
	return strings.TrimSpace(name)
}

func collectFlags(file string, node ast.Node, flags, reads map[string]bool) {
	switch v := node.(type) {
	case *ast.CompositeLit:
		if file == "utils/slh_proof_policy.go" && v.Type == nil && len(v.Elts) == 2 {
			if name := flagText(v.Elts[0]); strings.HasPrefix(name, "slh-proof-max-") {
				reads[name] = true
			}
		}
		if !(strings.HasPrefix(file, "command/ca/") || strings.HasPrefix(file, "utils/cautils/") || strings.HasPrefix(file, "flags/") || file == "utils/expected_eku.go") {
			return
		}
		kind, ok := v.Type.(*ast.SelectorExpr)
		if !ok || !strings.HasSuffix(kind.Sel.Name, "Flag") {
			return
		}
		for _, entry := range v.Elts {
			field, ok := entry.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, ok := field.Key.(*ast.Ident)
			if !ok || k.Name != "Name" {
				continue
			}
			if name := flagText(field.Value); name != "" {
				flags[name] = true
			}
		}
	case *ast.CallExpr:
		sel, ok := v.Fun.(*ast.SelectorExpr)
		if !ok || len(v.Args) != 1 {
			return
		}
		switch sel.Sel.Name {
		case "String", "StringSlice", "Int", "Int64", "Uint", "Uint64", "Duration", "Bool", "BoolT", "Float64", "Generic", "IntSlice", "GlobalString", "GlobalBool":
			if name := flagText(v.Args[0]); name != "" {
				reads[name] = true
			}
		}
	}
}

func assertConsumerCalls(t *testing.T, fn *ast.FuncDecl, required string) {
	t.Helper()
	found := make(map[string]bool)
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch target := call.Fun.(type) {
		case *ast.SelectorExpr:
			found[target.Sel.Name] = true
		case *ast.Ident:
			found[target.Name] = true
		}
		return true
	})
	for _, name := range strings.Fields(required) {
		if !found[name] {
			t.Errorf("%s no longer calls %s", fn.Name.Name, name)
		}
	}
}
