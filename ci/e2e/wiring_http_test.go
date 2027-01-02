// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func compareBindings(actual, expected []string) error {
	delta := make(map[string]int)
	for _, s := range actual {
		delta[s]++
	}
	for _, s := range expected {
		delta[s]--
	}
	var diff []string
	for name, n := range delta {
		if n != 0 {
			diff = append(diff, fmt.Sprintf("%+d %s", n, name))
		}
	}
	if len(diff) == 0 {
		return nil
	}
	slices.Sort(diff)
	return fmt.Errorf("unreviewed or missing binding(s):\n%s", strings.Join(diff, "\n"))
}

func wireImport(file *ast.File, e ast.Expr) string {
	id, ok := e.(*ast.Ident)
	if !ok || id.Obj != nil {
		return ""
	}
	for _, spec := range file.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		alias := path.Base(p)
		if p == "github.com/go-chi/chi/v5" {
			alias = "chi"
		}
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		if alias == id.Name {
			return p
		}
	}
	return ""
}

const serverModule = "github.com/BorealCryptosystems/bigfoot-ca/certificates"
const chiModule = "github.com/go-chi/chi/v5"

// Retain literal factory arguments: issuerChange(false) validates whereas
// issuerChange(true) activates. Middleware wrappers are not the operation.
func operationHandler(route string) string {
	parts := strings.SplitN(route, " ", 3)
	if len(parts) != 3 {
		return ""
	}
	expr, err := parser.ParseExpr(parts[2])
	if err != nil {
		return ""
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) == 0 {
		return ""
	}
	expr = call.Args[len(call.Args)-1]
	for {
		switch node := expr.(type) {
		case *ast.Ident:
			return node.Name
		case *ast.SelectorExpr:
			return node.Sel.Name
		case *ast.CallExpr:
			if len(node.Args) == 1 && stringValue(node.Args[0]) != "" && wireText(token.NewFileSet(), node.Fun) == "issuerPlans" {
				return wireText(token.NewFileSet(), node)
			}
			if len(node.Args) != 1 {
				return wireText(token.NewFileSet(), node)
			}
			if arg, ok := node.Args[0].(*ast.Ident); ok && (arg.Name == "true" || arg.Name == "false") {
				return wireText(token.NewFileSet(), node)
			}
			expr = node.Args[0]
		default:
			return ""
		}
	}
}

func TestOperationHandlerKeepsFactoryArgument(t *testing.T) {
	for suffix, want := range map[string]string{
		`authnz(issuerHandler(issuerPlans("plan")))`: `issuerPlans("plan")`,
		`authnz(issuerHandler(issuerPopulations))`:   "issuerPopulations",
		`authnz(issuerHandler(issuerCurrent))`:       "issuerCurrent",
		`authnz(issuerHandler(issuerChange(false)))`: "issuerChange(false)",
		`authnz(issuerHandler(issuerChange(true)))`:  "issuerChange(true)",
		`other(unknownFactory(true))`:                "unknownFactory(true)",
		`api.ScopedCRL`:                              "ScopedCRL",
	} {
		line := `source.go Route r.MethodFunc("POST", "/resource", ` + suffix + `)`
		if got := operationHandler(line); got != want {
			t.Errorf("%s: got %q, want %q", suffix, got, want)
		}
	}
	for _, invalid := range []string{"", "file function", "file function broken(", "file function r.Get()"} {
		if got := operationHandler(invalid); got != "" {
			t.Errorf("invalid mount %q produced %q", invalid, got)
		}
	}
}

// Follow the concrete router parameter or local constructor, including import
// aliases. A type conversion, filesystem handle or map method is not a mount.
func routerExpr(file *ast.File, expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.StarExpr:
		return routerExpr(file, x.X)
	case *ast.SelectorExpr:
		switch wireImport(file, x.X) {
		case chiModule:
			return x.Sel.Name == "Router" || x.Sel.Name == "Mux"
		case serverModule + "/api":
			return x.Sel.Name == "Router"
		case "net/http":
			return x.Sel.Name == "ServeMux" || x.Sel.Name == "DefaultServeMux"
		}
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg := wireImport(file, sel.X)
		switch sel.Sel.Name {
		case "NewRouter", "NewMux":
			return pkg == chiModule
		case "NewServeMux":
			return pkg == "net/http"
		case "With", "Group":
			return routerExpr(file, sel.X)
		}
	case *ast.Ident:
		if x.Name == "Router" && file.Name.Name == "api" {
			return true
		}
		if x.Obj == nil {
			return false
		}
		switch d := x.Obj.Decl.(type) {
		case *ast.Field:
			return routerExpr(file, d.Type)
		case *ast.AssignStmt:
			for i, lhs := range d.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Obj == x.Obj && i < len(d.Rhs) {
					return routerExpr(file, d.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			if d.Type != nil {
				return routerExpr(file, d.Type)
			}
			if len(d.Values) == 1 {
				return routerExpr(file, d.Values[0])
			}
		}
	}
	return false
}

func mountCall(files *token.FileSet, file *ast.File, call *ast.CallExpr) string {
	fn, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	method := fn.Sel.Name
	switch method {
	case "MethodFunc", "Mount", "HandleFunc", "Route", "Handle", "Method", "Post", "Put", "Patch", "Delete", "Get", "Head", "Options", "Connect", "Trace":
	default:
		return ""
	}
	pkg := wireImport(file, fn.X)
	switch {
	case method == "Route" && strings.HasPrefix(pkg, serverModule+"/"):
		if len(call.Args) < 1 || !routerExpr(file, call.Args[0]) {
			return ""
		}
	case pkg == "net/http" && (method == "Handle" || method == "HandleFunc"):
		if len(call.Args) != 2 {
			return ""
		}
	default:
		if len(call.Args) < 2 || !routerExpr(file, fn.X) {
			return ""
		}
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

// These branches dispatch outside a registry. Keep the handler, role and
// resource checks together so a missing alias or a removed gate is visible.
var directHandlers = map[string][]string{
	"ca/mtc_family_services.go attachMTCFamily":                                 {"ca.attachMTCGenerationUpdate(family.lifecycle)"},
	"ca/mtc_services.go attachMTC":                                              {"ca.attachMTCGenerationUpdate(validator)"},
	"ca/mtc_generation_distribution.go attachMTCGenerationUpdate":               {"mtcGenerationDistributionHandler(ca.mtcDistributionSrv.Handler, state, *options)", "ca.mtcDistributionSrv.Handler = handler"},
	"ca/mtc_generation_distribution.go mtcGenerationDistributionHandler":        {"transport.NewPrivateGenerationTrustUpdateHandler(state", "handler.ServeHTTP(w, r)", "resources.ServeHTTP(w, r)", "readers[sha256.Sum256(r.TLS.PeerCertificates[0].Raw)]", "if !allowed", "len(r.TLS.VerifiedChains) == 0"},
	"mtc/transport/generation_update.go NewPrivateGenerationTrustUpdateHandler": {"access.enter(w, r)", `r.URL.Path != "/internal/mtc/trust/state"`, "store.PublicationSnapshot(", "json.Marshal(value)", "w.Write(data)"},
	"mtc/transport/generation_update.go GenerationUpdateClient.Fetch":           {`http.NewRequestWithContext(ctx, http.MethodGet, client.RPC.base+"/internal/mtc/trust/state", nil)`, "client.RPC.http.Do(request)", "client.Store.PrepareDelegatedGeneration("},
	"mtc/transport/guard_client.go GuardClient.path":                            {`prefix := "/internal/mtc/guard"`, `c.LogNumber != 0`, `strconv.FormatUint(uint64(c.LogNumber), 10)`, `return prefix + "/" + operation`},
	"mtc/transport/mirror_client.go MirrorClient.path":                          {`prefix := "/internal/mtc/mirror/"`, `c.LogNumber != 0`, `strconv.FormatUint(uint64(c.LogNumber), 10)`, `return prefix + operation`},
	"mtc/transport/fenced_family.go GuardClient.fencedPath":                     {`fencedLogPath("guard", c.LogNumber, operation)`},
	"mtc/transport/fenced_family.go MirrorClient.fencedPath":                    {`fencedLogPath("mirror", c.LogNumber, operation)`},
	"mtc/transport/fenced_family.go fencedLogPath":                              {`prefix := "/internal/mtc/v2/" + role`, `number != 0`, `strconv.FormatUint(uint64(number), 10)`, `return prefix + "/" + operation`},

	"mtc/transport/fenced_client.go lookupFencedEffect":  {"client.call(ctx, http.MethodPost, path", "response.Found"},
	"mtc/transport/c2sp_monitor.go NewC2SPMirrorHandler": {"handleAddCheckpoint(w, r, replica, a)", "handleAddEntries(w, r, replica, a)", "handleSignSubtree(w, r, replica, a)", "replica.CheckpointNote()", "replica.EntryBundle(", "replica.Tile("},
	"internal/metrix/meter.go New":                       {"promhttp.HandlerFor(", "m.Handler = mux"},
	"authority/admin/api/handler.go Route":               {"extractAuthorizeTokenAdmin(requireAPIEnabled(next))", "requireAuthorityPolicyWriter(next)", "requireScopedPolicyAdmin(", "requireEABEnabled("},
	"ra/service.go ServeHTTP":                            {"s.handle(r)"},

	"ca/mtc_role.go routeAuthorityAPI":                                {"case classicAuthorityRole: route = api.Route", "case mtcAuthorityRole: route = api.RouteMTC", "route(r)", "route(versioned)"},
	"ca/ca.go Init":                                                   {"routeAuthorityAPI(apiMux, role)", "ca.listenerGate.wrap(apiHandler, false, cfg.RequireClientCertificate)", "ca.listenerGate.wrap(acmeHandler, true, cfg.RequireClientCertificate)", "ca.listenerGate.wrapWithoutLiveness(insecureHandler)", "cfg.RAOperations != nil", "cfg.AuthorityConfig.EnableAdmin", "ca.shouldServeSCEPEndpoints()", `scepPrefix := "scep"`, "cfg.DB != nil", "requireCanonicalACMEHost("},
	"ca/listener_request_gate.go wrapWithLiveness":                    {`liveness && r.Method == http.MethodGet && r.URL.String() == "/livez"`, "writeListenerLiveness(w)"},
	"ra/service.go handle":                                            {"r.URL.Path == ReadPath", "r.URL.Path != RevokePath", "r.URL.Path != SignPath"},
	"mtc/transport/distribution.go NewPrivateC2SPDistributionHandler": {"r.Method != http.MethodGet", `resource == "checkpoint"`, `resource == "landmarks"`, `strings.HasPrefix(resource, "tile/")`},
	"mtc/transport/distribution_live.go Handler":                      {"r.Method != http.MethodGet", `resource == "checkpoint"`, `resource == "landmarks"`, `strings.HasPrefix(resource, "tile/")`},
	"mtc/transport/public_distribution.go Handler":                    {"r.Method != http.MethodGet", `resource == "checkpoint"`, `resource == "ldp" && public.LDPEnabled`, `resource == "landmarks"`, `strings.HasPrefix(resource, "tile/")`},
	"mtc/transport/public_mirror.go Handler":                          {"r.Method != http.MethodGet", "servePublicMirrorSnapshot("},
	"mtc/transport/public_mirror.go servePublicMirrorSnapshot":        {`resource == "checkpoint"`, `strings.HasPrefix(resource, "tile/")`},
	"mtc/transport/trust_update.go NewPrivateTrustUpdateHandler":      {"r.Method != http.MethodGet", `r.URL.Path != "/internal/mtc/trust/state"`},
}

func checkDirectHandlers(t *testing.T, sources map[string]string) {
	t.Helper()
	for name, parts := range directHandlers {
		for _, s := range parts {
			if !strings.Contains(sources[name], s) {
				t.Errorf("%s missing dispatch or guard %q", name, s)
			}
		}
	}
}

func fixtureAST(t *testing.T, src string) (*token.FileSet, *ast.File) {
	t.Helper()
	fs := token.NewFileSet()
	file, err := parser.ParseFile(fs, "fixture.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fs, file
}

func TestRouterContext(t *testing.T) {
	fs, file := fixtureAST(t, `package fixture
 import (
  "net/http"
  routes "github.com/go-chi/chi/v5"
  "golang.org/x/sys/windows"
 )
 func mount(register routes.Router, other Client) {
  register.Get("/status",ready)
  nested := http.NewServeMux()
  nested.HandleFunc("POST /issue",issue)
  other.Handle("/status",fake)
  windows.Handle(f.Fd())
  { nested := other; nested.HandleFunc("/ignored",f) }
 }`)
	var actual []string
	ast.Inspect(file, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if s := mountCall(fs, file, c); s != "" {
				actual = append(actual, s)
			}
		}
		return true
	})
	expected := []string{`register.Get("/status", ready)`, `nested.HandleFunc("POST /issue", issue)`}
	if err := compareBindings(actual, expected); err != nil {
		t.Fatal(err)
	}
	t.Run("orphan route", func(t *testing.T) {
		if compareBindings(actual, expected[:1]) == nil {
			t.Fatal("accepted a route with no contract")
		}
	})
	t.Run("wrong mount prefix", func(t *testing.T) {
		if compareBindings(actual, []string{expected[0], `nested.HandleFunc("POST /admin/issue", issue)`}) == nil {
			t.Fatal("accepted a different prefix")
		}
	})
	t.Run("duplicate in place of another route", func(t *testing.T) {
		if compareBindings([]string{actual[0], actual[0]}, expected) == nil {
			t.Fatal("accepted a duplicate")
		}
	})
}

// The dispatch scanner prints parsed ASTs without comments, not raw sources.
func TestDirectHandlerIgnoresComments(t *testing.T) {
	fs, file := fixtureAST(t, `package fixture
func handler() {
 // store.PublicationSnapshot(ctx)
 actual.Call()
}`)
	body := wireText(fs, file.Decls[0])
	if strings.Contains(body, "store.PublicationSnapshot(") {
		t.Fatal("comment satisfied a required handler call")
	}
	if !strings.Contains(body, "actual.Call()") {
		t.Fatal("real handler call was lost")
	}
}
