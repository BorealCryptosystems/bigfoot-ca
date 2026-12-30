// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Walk declarations independently of route registration. Include unexported
// functions and platform alternatives. A location disambiguates build tags
// and init functions. The result describes intended exposure, never a PASS
// for a runtime action. HTTPBindings separately checks the actual mounts.
type functionClass string

const (
	fullAccess   functionClass = "api-sdk-cli"
	sdkOnly      functionClass = "sdk-only"
	localOnly    functionClass = "local"
	internalOnly functionClass = "internal"
	unwired      functionClass = "needs-wiring"
)

type functionDecision struct {
	class  functionClass
	reason string
}

type functionReview struct {
	decisions map[string]functionDecision
	seen      map[string]bool
	groups    map[string]bool
}

func TestFunctionalInventory(t *testing.T) {
	r := reviewedFunctions(t)
	type declaration struct {
		pkg, receiver, name, location string
		fn                            *ast.FuncDecl
		fset                          *token.FileSet
	}
	// Keep only the signature and metadata. Bodies are not needed for the
	// reverse classification and the mount check inspects them separately.
	var declarations []declaration
	symbols := make(map[string][]string)
	counts := make(map[functionClass]int)
	for _, base := range []string{"certificates", "cli", "cli-utils", "crypto"} {
		root := filepath.Join("..", "..", base)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "vendor", "testdata", ".git", "examples":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(filepath.Join("..", ".."), path)
			if err != nil {
				return err
			}
			pkg := filepath.ToSlash(filepath.Dir(rel))
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				receiver := ""
				if fn.Recv != nil {
					receiver = strings.TrimPrefix(wireText(fset, fn.Recv.List[0].Type), "*") + "."
				}
				location := fmt.Sprintf("%s:%d", d.Name(), fset.Position(fn.Pos()).Line)
				fn.Body = nil
				symbols[pkg] = append(symbols[pkg], receiver+fn.Name.Name)
				declarations = append(declarations, declaration{
					pkg: pkg, receiver: receiver, name: fn.Name.Name, location: location, fn: fn, fset: fset,
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	r.groups = checkReviewedGroups(t, symbols)
	for _, decl := range declarations {
		key := decl.pkg + "." + decl.receiver + decl.name
		decision := r.classify(decl.pkg, decl.receiver, decl.fn, decl.fset)
		if decision.class == unwired || decision.reason == "" {
			t.Errorf("unreviewed integration function %s (%s)", key, decl.location)
		}
		t.Logf("function\t%s@%s\t%s\t%s", key, decl.location, decision.class, decision.reason)
		counts[decision.class]++
	}
	for key := range r.decisions {
		if !r.seen[key] {
			t.Errorf("reviewed declaration disappeared: %s", key)
		}
	}
	for _, class := range []functionClass{fullAccess, sdkOnly, localOnly, internalOnly, unwired} {
		t.Logf("functions\t%s\t%d", class, counts[class])
	}
}

func (r *functionReview) classify(pkg, receiver string, fn *ast.FuncDecl, files *token.FileSet) functionDecision {
	name := fn.Name.Name
	key := pkg + "." + receiver + name
	if d, ok := r.decisions[key]; ok {
		r.seen[key] = true
		return d
	}
	if !r.groups[pkg] {
		return functionDecision{unwired, "package declarations require review"}
	}
	if serviceBoundary(pkg, receiver, name) {
		return functionDecision{unwired, "service integration operation"}
	}
	// New operations in the authority, public clients and HTTP controllers
	// must be classified even when no route or client calls them yet.
	switch pkg {
	case "certificates/authority":
		if receiver == "Authority." && fn.Name.IsExported() {
			return functionDecision{unwired, "authority method"}
		}
	case "certificates/ca":
		switch receiver {
		case "Client.", "AdminClient.", "ACMEClient.", "ACMERevocationClient.", "CA.":
			if fn.Name.IsExported() {
				return functionDecision{unwired, "CA or SDK method"}
			}
		}
		if receiver == "" && fn.Name.IsExported() {
			return functionDecision{unwired, "CA or SDK function"}
		}
	case "certificates/api", "certificates/acme/api", "certificates/authority/admin/api", "certificates/scep/api":
		if containsResponseWriter(files, fn) {
			return functionDecision{unwired, "HTTP responder"}
		}
	case "certificates/commands":
		if strings.HasSuffix(name, "Action") {
			return functionDecision{unwired, "server command"}
		}
	case "certificates/ra":
		if fn.Name.IsExported() {
			return functionDecision{unwired, "RA integration"}
		}
	}
	switch {
	case strings.HasPrefix(pkg, "certificates/cmd/") || pkg == "cli/cmd/bigfoot":
		return functionDecision{localOnly, "executable entry or operator-controlled process"}
	case pkg == "certificates/pki" && fn.Name.IsExported():
		return functionDecision{localOnly, "provisioning, hierarchy or file operations on the operator host"}
	case strings.HasPrefix(pkg, "crypto/kms/") && !strings.Contains(pkg, "/internal/") && fn.Name.IsExported():
		return functionDecision{unwired, "unreviewed key manager operation"}
	case strings.HasPrefix(pkg, "crypto/") && !strings.Contains(pkg, "/internal/") && fn.Name.IsExported():
		return functionDecision{localOnly, "library primitive or provider adapter used in process"}
	case pkg == "certificates/mtc/cosign" || pkg == "certificates/mtc/guard" || pkg == "certificates/mtc/mirror":
		if fn.Name.IsExported() {
			return functionDecision{unwired, "unreviewed MTC service operation"}
		}
		return functionDecision{internalOnly, "protected checkpoint, log or signature transition"}
	case pkg == "certificates/mtc/ledger" || pkg == "certificates/mtc/effect":
		return functionDecision{internalOnly, "durable transaction step owned by the MTC protocol"}
	case strings.HasPrefix(pkg, "certificates/mtc/internal/"):
		return functionDecision{internalOnly, "internal nosql adapter, not a public operational surface"}
	case strings.HasPrefix(pkg, "certificates/mtc/") && fn.Name.IsExported():
		return functionDecision{localOnly, "in-process MTC trust, proof or component configuration"}
	case strings.HasPrefix(pkg, "certificates/mtc/"):
		return functionDecision{internalOnly, "MTC service component without a separate operator action"}
	case pkg == "certificates/ca/identity":
		return functionDecision{localOnly, "client-side credential and identity files"}
	case pkg == "certificates/scep":
		return functionDecision{internalOnly, "device enrollment protocol operation under the SCEP provisioner"}
	case pkg == "certificates/authority/provisioner":
		return functionDecision{internalOnly, "provisioner authorization, claims and identity policy below the management interface"}
	case pkg == "certificates/authority/config" && fn.Name.IsExported():
		return functionDecision{localOnly, "server configuration, initialization and validation"}
	case strings.HasPrefix(pkg, "certificates/db") || strings.Contains(pkg, "/db/"):
		return functionDecision{internalOnly, "storage implementation behind the authority or maintenance tool"}
	case strings.HasPrefix(pkg, "cli/command/") && strings.HasSuffix(name, "Action"):
		return functionDecision{unwired, "command action without a reviewed consumer"}
	case pkg == "certificates/ca" && fn.Name.IsExported() && ast.IsExported(strings.TrimSuffix(receiver, ".")):
		return functionDecision{unwired, "unreviewed SDK receiver"}
	default:
		return functionDecision{internalOnly, "implementation helper without an independent operation"}
	}
}

func containsResponseWriter(files *token.FileSet, fn *ast.FuncDecl) bool {
	for _, field := range fn.Type.Params.List {
		if wireText(files, field.Type) == "http.ResponseWriter" {
			return true
		}
	}
	return false
}

// Changing or adding a public entry point must not become an implicit
// exception just because the handler is missing from the route registry.
func TestFunctionalInventoryRejectsUnwired(t *testing.T) {
	files, f := fixtureAST(t, `package candidate
func operation(w http.ResponseWriter){}
func (a *Authority) Execute(){}
func (c *Client) Execute(){}
func runAction(){}
func (s *Service) Repair(){}
func (i *Issuer) Execute(){}
func (o *Order) finalizeAnother(){}
func (c *SoftCAS) Execute(){}
func (k *SoftKMS) Rotate(){}
func (s *Server) Execute(){}
func (a *AnyClient) Execute(){}
func (k *ExternalKMS) Rotate(){}
func (s *Replica) Rotate(){}
func ConvertAnother(){}
`)
	for i, item := range []struct{ pkg, receiver string }{
		{"certificates/api", ""}, {"certificates/authority", "Authority."},
		{"certificates/ca", "Client."}, {"cli/command/ca", ""},
		{"certificates/ra", "Service."}, {"certificates/mtc/issuer", "Issuer."},
		{"certificates/acme", "Order."}, {"certificates/cas/softcas", "SoftCAS."},
		{"crypto/kms/softkms", "SoftKMS."}, {"certificates/server", "Server."},
		{"certificates/ca", "AnyClient."}, {"crypto/kms/newkms", "ExternalKMS."}, {"certificates/mtc/mirror", "Replica."},
		{"certificates/db/conversion", ""},
	} {
		fn := f.Decls[i].(*ast.FuncDecl)
		r := functionReview{groups: map[string]bool{item.pkg: true}}
		if got := r.classify(item.pkg, item.receiver, fn, files); got.class != unwired {
			t.Errorf("%s: unexpected classification %v", item.pkg, got)
		}
	}
}

func reviewedFunctions(t *testing.T) *functionReview {
	t.Helper()
	r := &functionReview{decisions: make(map[string]functionDecision), seen: make(map[string]bool)}
	r.reviewAuthority(t)
	r.reviewClients(t)
	r.reviewServices(t)
	r.reviewIntegrationObjects(t)
	r.reviewMTCGenerations(t)
	r.reviewResponders(t)
	r.reviewCommands(t)
	r.reviewIssuerInterfaces(t)
	r.reviewIssuerProtocolInterfaces(t)
	r.reviewIssuerUtilities(t)
	r.reviewIssuerPipeline(t)
	r.reviewIssuerStorage(t)
	return r
}

func (r *functionReview) add(t *testing.T, component string, class functionClass, reason, symbols string) {
	t.Helper()
	for _, name := range strings.Fields(symbols) {
		key := component + "." + name
		if _, seen := r.decisions[key]; seen {
			t.Errorf("ambiguous exposure for %s", key)
		}
		r.decisions[key] = functionDecision{class, reason}
	}
}

func (r *functionReview) reviewCommands(t *testing.T) {
	t.Helper()
	// Resolve business operations independently of which flags happen to be
	// shared by the command. A new transport-bearing action cannot default to
	// local just because no mounted operation has considered it yet.
	remote := make(map[string]bool)
	include := func(commands string) {
		if !strings.HasPrefix(commands, "exception:") {
			for _, cmd := range strings.Fields(commands) {
				remote[cmd] = true
			}
		}
	}
	for _, commands := range nativeActions {
		include(commands)
	}
	for _, commands := range accountActions {
		include(commands)
	}
	for _, variants := range acmeSpecializations {
		for _, variant := range variants {
			include(variant.cli)
		}
	}
	for handler := range adminEvidence() {
		include(adminAction(handler))
	}
	data, err := os.ReadFile("testdata/cli-options.txt")
	if err != nil {
		t.Fatal(err)
	}
	commandDecisions := make(map[string]functionClass)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		key, options, _ := strings.Cut(strings.TrimSpace(line), " ")
		pkg, cmd, _ := strings.Cut(key, ".")
		action, _, _ := strings.Cut(cmd, "/")
		path := commandPath(key)
		class, reason := localOnly, "operator-side command "+path
		if remote[path] {
			class, reason = fullAccess, "remote command "+path
		} else if strings.Contains(" "+options+" ", " client-cert ") {
			t.Errorf("no reviewed network contract for %s", path)
		}
		if action == "inline" || pkg == "ca/acme" && (action == "order" || action == "account" || action == "authorization") {
			// Anonymous callbacks use their reviewed action IDs. commandInputs
			// independently verifies the registration and actual flag reads.
			t.Logf("callback\t%s\t%s\t%s", key, class, reason)
			continue
		}
		actionKey := pkg + "." + action
		if previous, exists := commandDecisions[actionKey]; exists {
			if previous != class {
				t.Errorf("conflicting exposure for command factory %s", actionKey)
			}
			continue
		}
		commandDecisions[actionKey] = class
		r.add(t, "cli/command/"+pkg, class, reason+"; shared action variants are listed in the CLI manifest", action)
	}
	r.add(t, "cli/command/ca", fullAccess, "registered intermediate bundle retrieval", "intermediatesCommand")
	r.add(t, "cli/command/ca/acme", fullAccess, "registered account, order and authorization actions", "managed")
	r.add(t, "certificates/commands", localOnly, "server startup, onboarding, export and MTC process control", "appAction exportAction mtcServiceAction onboardAction")
}
