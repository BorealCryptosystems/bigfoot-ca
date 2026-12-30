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
	"strings"
	"testing"
)

// These are reviewed attachments to listeners, including the middleware and
// symbolic ACME path builders. Compare actual calls instead of a route count.
// New entries require a reviewed consumer and a positive or refusal scenario.
func TestHTTPBindings(t *testing.T) {
	routes := wireInventory(t)
	data, err := os.ReadFile("testdata/http-bindings.txt")
	if err != nil {
		t.Fatal(err)
	}
	expected := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(data), "\r", "")), "\n")
	if err := compareBindings(routes, expected); err != nil {
		t.Error(err)
	}
}

func wireInventory(t *testing.T) []string {
	t.Helper()
	// Require the return consumers as well as the dispatch call. A handler
	// returning HTTP 200 alone cannot establish a usable client result.
	decoders := map[string]string{
		"issuerAdminCall":                              "NewRequestWithContext generateAdminToken Do readLimitedClientBody Close decodeIssuerAdminError decodeIssuerAdminSuccess",
		"GetAdminWithContext":                          "readProtoJSON",
		"RevokeWithContext":                            "readRevocationResponse",
		"RekeyWithContext":                             "readJSON",
		"RenewWithTokenAndContext":                     "readJSON",
		"signWithLimit":                                "ReadAll Unmarshal",
		"caBundle":                                     "readLimitedClientBody",
		"GetAccountOrdersContext":                      "getAccountOrdersPaginated",
		"ReadManagedOrderContext":                      "ValidateAccountResource GetOrderContext",
		"GetGenericACMEAccountContext":                 "parseGenericAccountResponse",
		"GetGenericAuthorizationContext":               "readGenericAuthorization",
		"GetSignedCertificateChainContext":             "validateResourceURL decodeSLHACMEChain",
		"NewACMEClientWithAccountKeyContext":           "postMutationContext readJSON validateAccountURL",
		"RegisterGenericACMEAccountContext":            "postWithAcceptContext selectGenericACMEAccount",
		"NewGenericOrderContext":                       "NewGenericOrderWithProfileContext",
		"NewGenericOrderWithProfileContext":            "postWithAcceptContext readGenericOrder sameGenericOrderIdentifiers",
		"NewTrackedOrderContext":                       "newOrderContext",
		"newOrderContext":                              "postSignedACMERequest readStrictACMEJSON",
		"GetAuthzContext":                              "postWithAcceptContext readACMESuccessJSON validACMEAuthorizationResponse",
		"GetChallengeContext":                          "postWithAcceptContext readACMESuccessJSON validACMEChallengeResponse",
		"ValidateChallengeContext":                     "ValidateWithPayloadContext",
		"ValidateWithPayloadContext":                   "postMutationContext readACMESuccessJSON validACMEChallengeResponse",
		"GetGenericChallengeContext":                   "genericChallengeRequest",
		"ActivateGenericChallengeContext":              "genericChallengeRequest",
		"genericChallengeRequest":                      "postWithAcceptContext readACMESuccessJSON",
		"ValidateKEMChallengeContext":                  "ClientProof postMutationContext readStrictACMEJSON",
		"FinalizeGenericOrderContext":                  "postWithAcceptContext readGenericOrder",
		"FinalizePoPOrderContext":                      "postMutationContext readPoPOrderResponse",
		"RevokeCertificateWithCertificateKeyContext":   "validateRevocationCertificateSigner postWithSignerContext completeRevocationResponse",
		"RevokeCertificateWithAccountKeyContext":       "prepareRevocationPayload postWithAcceptContext completeRevocationResponse",
		"FetchMTCOrderContext":                         "postWithAcceptContext parseMTCOrderResponse",
		"FetchMTCBundleContext":                        "postWithAcceptContext parseMTCBundleResponseWithPolicy",
		"FinalizeMTCOrderContext":                      "postMutationContext mtcFinalizeResult",
		"FinalizeMTCLifecycleOrderWithLifetimeContext": "postMutationContext mtcFinalizeResult",
		"RevokeMTCCertificateContext":                  "postMutationContext mtcMutationProblem",
		"GetRenewalInfo":                               "ARIIdentifier readLimitedClientBody Unmarshal",
	}
	var routes []string
	inputs := newCommandInputs()
	sdk := make(map[string]*ast.FuncDecl)
	clients := make(map[string]bool)
	admin := make(map[string]string)
	adminFunctions := make(map[string]*ast.FuncDecl)
	manual := make(map[string]string)
	constants := make(map[string]string)
	rpc := rpcInventory{factories: make(map[string]bool), handlers: make(map[string]string), clients: make(map[string]string)}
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
			source, err := parser.ParseFile(files, path, nil, 0)
			if err != nil {
				return err
			}
			if base == "certificates" && (rel == "ra/contract.go" || rel == "mtc/transport/local_refresh.go" || rel == "ca/adminClient.go") {
				for _, d := range source.Decls {
					gen, ok := d.(*ast.GenDecl)
					if !ok || gen.Tok != token.CONST {
						continue
					}
					for _, spec := range gen.Specs {
						v := spec.(*ast.ValueSpec)
						if len(v.Names) == 1 && len(v.Values) == 1 {
							constants[rel+" "+v.Names[0].Name] = stringValue(v.Values[0])
						}
					}
				}
			}
			if base != "certificates" {
				inputs.record(base, rel, source)
				if base == "cli" {
					checkMTCActionCalls(t, rel, source)
				}
				return nil
			}
			for _, decl := range source.Decls {
				name := "package"
				receiverName := ""
				if fn, ok := decl.(*ast.FuncDecl); ok {
					name = fn.Name.Name
					if fn.Recv != nil {
						receiverName = strings.TrimPrefix(wireText(files, fn.Recv.List[0].Type), "*")
					}
					if _, ok := directHandlers[rel+" "+receiverName+"."+name]; ok {
						manual[rel+" "+receiverName+"."+name] = wireText(files, fn)
					}
					if _, ok := directHandlers[rel+" "+name]; ok {
						manual[rel+" "+name] = wireText(files, fn)
					}
					if filepath.ToSlash(filepath.Dir(rel)) == "ca" {
						if fn.Recv == nil && name == "NewACMEClientWithAccountKeyContext" {
							clients[name] = true
						}
						if fn.Recv != nil {
							receiver := wireText(files, fn.Recv.List[0].Type)
							if slices.Contains([]string{"*Client", "*ACMEClient", "*ACMERevocationClient", "*AdminClient", "*slhAdminProofTransport"}, receiver) {
								clients[name] = true
							}
							if receiver == "*AdminClient" {
								admin[name] = wireText(files, fn)
								adminFunctions[name] = fn
							}
							if rel == "ca/client.go" && receiver == "*Client" {
								sdk[name] = fn
							}
						}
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
					if call, ok := node.(*ast.CallExpr); ok {
						if strings.HasPrefix(rel, "mtc/transport/") {
							rpc.collect(t, files, name, receiverName, call)
						}
						if line := mountCall(files, source, call); line != "" {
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
	for key, want := range map[string]string{
		"ra/contract.go SignPath":                         "/1.0/ra/sign",
		"ra/contract.go RevokePath":                       "/1.0/ra/revoke",
		"ra/contract.go ReadPath":                         "/1.0/ra/operations",
		"mtc/transport/local_refresh.go localRefreshPath": "/internal/mtc/mirror/public/refresh",
		"ca/adminClient.go adminURLPrefix":                "admin",
	} {
		if constants[key] != want {
			t.Errorf("wrong listener prefix or path for %s", key)
		}
	}
	checkDirectHandlers(t, manual)
	rpc.check(t, manual)
	checkSDKTargets(t, sdk, routes)
	checkACMEConsumerPaths(t, inputs)
	checkOperations(t, routes, clients)
	checkAdminClients(t, admin, adminFunctions, routes)
	inputs.check(t)
	slices.Sort(routes)
	return routes
}

func wireText(files *token.FileSet, node ast.Node) string {
	var b bytes.Buffer
	if err := printer.Fprint(&b, files, node); err != nil {
		panic(err)
	}
	return strings.Join(strings.Fields(b.String()), " ")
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
