// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
	"testing"
)

// The SDK is checked separately from the server. Pin the wire path (including
// dynamic components), dispatch verb and destination of the response decoder.
type clientBinding struct {
	method, route, handler string
}

var nativeClients = map[string]clientBinding{
	"VersionWithContext":        {"GET", "/version", "Version"},
	"HealthWithContext":         {"GET", "/health", "Health"},
	"RootWithContext":           {"GET", "/root/{sha}", "Root"},
	"RootsWithContext":          {"GET", "/roots", "Roots"},
	"FederationWithContext":     {"GET", "/federation", "Federation"},
	"ProvisionersWithContext":   {"GET", "/provisioners", "Provisioners"},
	"ProvisionerKeyWithContext": {"GET", "/provisioners/{kid}/encrypted-key", "ProvisionerKey"},
	"SignWithContext":           {"POST", "/sign", "Sign"},
	"RenewWithContext":          {"POST", "/renew", "Renew"},
	"RenewWithTokenAndContext":  {"POST", "/renew", "Renew"},
	"RekeyWithContext":          {"POST", "/rekey", "Rekey"},
	"RevokeWithContext":         {"POST", "/revoke", "Revoke"},
	"SSHSignWithContext":        {"POST", "/ssh/sign", "SSHSign"},
	"SSHRenewWithContext":       {"POST", "/ssh/renew", "SSHRenew"},
	"SSHRekeyWithContext":       {"POST", "/ssh/rekey", "SSHRekey"},
	"SSHRevokeWithContext":      {"POST", "/ssh/revoke", "SSHRevoke"},
	"SSHRootsWithContext":       {"GET", "/ssh/roots", "SSHRoots"},
	"SSHFederationWithContext":  {"GET", "/ssh/federation", "SSHFederation"},
	"SSHConfigWithContext":      {"POST", "/ssh/config", "SSHConfig"},
	"SSHCheckHostWithContext":   {"POST", "/ssh/check-host", "SSHCheckHost"},
	"SSHGetHostsWithContext":    {"GET", "/ssh/hosts", "SSHGetHosts"},
	"SSHBastionWithContext":     {"POST", "/ssh/bastion", "SSHBastion"},
}

func checkSDKTargets(t *testing.T, sdk map[string]*ast.FuncDecl, routes []string) {
	t.Helper()
	targets := make(map[string]bool)
	for _, route := range routes {
		targets[route] = true
	}
	for name, c := range nativeClients {
		target := fmt.Sprintf("api/api.go Route r.MethodFunc(%q, %q, %s)", c.method, c.route, c.handler)
		if !targets[target] {
			t.Errorf("SDK method %s without server target: %s", name, target)
		}
		if err := checkClientMethod(sdk[name], c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, fn := range sdk {
		if _, known := nativeClients[name]; known {
			continue
		}
		text := wireText(token.NewFileSet(), fn)
		if name == "RootFingerprintWithContext" {
			if !strings.Contains(text, `Path: "/health"`) || !strings.Contains(text, "resp.TLS.VerifiedChains") || !strings.Contains(text, "return x509util.Fingerprint(") {
				t.Error("root fingerprint must derive from a verified health connection")
			}
		} else if strings.Contains(text, "ResolveReference(") && strings.Contains(text, "Path:") {
			t.Errorf("SDK target not reviewed for %s", name)
		}
	}
}

func checkClientMethod(fn *ast.FuncDecl, c clientBinding) error {
	if fn == nil {
		return fmt.Errorf("missing Go method")
	}
	text := func(node ast.Node) string { return wireText(token.NewFileSet(), node) }
	wantPath := fmt.Sprintf("%q", c.route)
	switch c.route {
	case "/root/{sha}":
		wantPath = `"/root/" + sha256Sum`
	case "/provisioners/{kid}/encrypted-key":
		wantPath = `"/provisioners/" + kid + "/encrypted-key"`
	}
	var pathOK, dispatch, status, handled bool
	var decoded string
	var returned []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.KeyValueExpr:
			if text(v.Key) == "Path" && text(v.Value) == wantPath {
				pathOK = true
			}
		case *ast.SelectorExpr:
			if text(v) == "resp.StatusCode" {
				status = true
			}
		case *ast.CallExpr:
			if len(v.Args) == 0 {
				return true
			}
			switch f := v.Fun.(type) {
			case *ast.SelectorExpr:
				if text(v.Args[0]) != "ctx" {
					return true
				}
				switch f.Sel.Name {
				case "GetWithContext", "PostWithContext":
					dispatch = len(v.Args) > 1 && text(v.Args[1]) == "u.String()" && strings.EqualFold(strings.TrimSuffix(f.Sel.Name, "WithContext"), c.method)
				case "NewRequestWithContext":
					dispatch = len(v.Args) > 2 && text(v.Args[1]) == fmt.Sprintf("%q", c.method) && text(v.Args[2]) == "u.String()"
				}
			case *ast.Ident:
				if f.Name == "readError" && text(v.Args[0]) == "resp" {
					handled = true
				}
				if f.Name == "readJSON" && len(v.Args) == 2 && text(v.Args[0]) == "resp.Body" {
					decoded = text(v.Args[1])
				}
			}
		case *ast.ReturnStmt:
			if c.handler == "Revoke" && len(v.Results) == 1 &&
				text(v.Results[0]) == "readRevocationResponse(resp.Body, req.IssuanceID)" {
				decoded = text(v.Results[0])
				returned = append(returned, decoded)
			}
			if len(v.Results) == 2 && text(v.Results[1]) == "nil" {
				returned = append(returned, text(v.Results[0]))
			}
		}
		return true
	})
	if !pathOK || !dispatch {
		return fmt.Errorf("method has no matching %s %s target", c.method, c.route)
	}
	if !status || !handled {
		return fmt.Errorf("missing response status or error consumer")
	}
	if decoded == "" || len(returned) == 0 {
		return fmt.Errorf("response not consumed")
	}
	for _, r := range returned {
		if r != decoded {
			return fmt.Errorf("decoded %s but returned %s", decoded, r)
		}
	}
	return nil
}

func TestSDKBindingControl(t *testing.T) {
	const valid = `package fixture
 func (c *Client) HealthWithContext(ctx context.Context)(*Response,error){
 u:=c.endpoint.ResolveReference(&url.URL{Path:"/health"})
 resp,err:=c.client.GetWithContext(ctx,u.String())
 if err!=nil{return nil,err}
 if resp.StatusCode>=400{return nil,readError(resp)}
 var health Response
 if err:=readJSON(resp.Body,&health);err!=nil{return nil,err}
 return &health,nil
 }`
	for _, tc := range []struct{ name, before, after string }{
		{"valid", "", ""},
		{"method without target", "/health", "/other"},
		{"wrong prefix", "/health", "/admin/health"},
		{"response not consumed", "return &health,nil", "return &Response{},nil"},
		{"unrelated decoder", "readJSON(resp.Body", "readJSON(other.Body"},
		{"method mismatch", "GetWithContext", "PostWithContext"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, file := fixtureAST(t, strings.Replace(valid, tc.before, tc.after, 1))
			err := checkClientMethod(file.Decls[0].(*ast.FuncDecl), nativeClients["HealthWithContext"])
			if (err != nil) != (tc.before != "") {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestSDKRevocationBindingControl(t *testing.T) {
	const valid = `package fixture
 func (c *Client) RevokeWithContext(ctx context.Context)(*Response,error){
 u:=c.endpoint.ResolveReference(&url.URL{Path:"/revoke"})
 resp,err:=c.client.PostWithContext(ctx,u.String())
 if err!=nil{return nil,err}
 if resp.StatusCode>=400{return nil,readError(resp)}
 return readRevocationResponse(resp.Body,req.IssuanceID)
 }`
	for _, tc := range []struct{ name, before, after string }{
		{"valid", "", ""},
		{"foreign body", "resp.Body", "other.Body"},
		{"foreign issuance", "req.IssuanceID", "other.IssuanceID"},
		{"ignored result", "return readRevocationResponse(resp.Body,req.IssuanceID)", "readRevocationResponse(resp.Body,req.IssuanceID);return &Response{},nil"},
		{"wrong endpoint", "/revoke", "/sign"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, file := fixtureAST(t, strings.Replace(valid, tc.before, tc.after, 1))
			err := checkClientMethod(file.Decls[0].(*ast.FuncDecl), nativeClients["RevokeWithContext"])
			if (err != nil) != (tc.before != "") {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

// Administrative reads, mutations and pagination must stay interruptible.
// Pair each concrete request with the handler rather than treating all
// uses of one HTTP method or decoder as interchangeable.
func checkAdminClients(t *testing.T, methods map[string]string, functions map[string]*ast.FuncDecl, routes []string) {
	t.Helper()
	evidence := adminEvidence()
	for _, line := range routes {
		if !strings.HasPrefix(line, "authority/admin/api/") {
			continue
		}
		handler := operationHandler(line)
		if handler == "issueSLHProofAdminHandle" || handler == "getRevocationStatus" {
			continue
		}
		method := strings.TrimSuffix(evidence[handler].sdk, "WithContext")
		_, args, _ := strings.Cut(line, "MethodFunc(")
		parts := strings.Split(args, "\"")
		if len(parts) < 4 || parts[1] == "" {
			t.Errorf("missing method or route for %s", handler)
			continue
		}
		verb, resource := parts[1], parts[3]
		if binding, ok := guidedBindings[handler]; ok {
			fn := functions[binding.sdk]
			if fn == nil || verb != binding.verb || resource != binding.route || !strings.Contains(methods[binding.sdk], "return c.issuerPlanCall("+binding.expression+")") || strings.Count(methods[binding.sdk], "c.issuerPlanCall(") != 1 || !strings.Contains(methods["issuerPlanCall"], "c.issuerAdminCall(ctx, method, route, nil, input, &v)") || !strings.Contains(methods["issuerPlanCall"], "return &v, nil") {
				t.Errorf("%s: guided request or result binding changed", binding.sdk)
			}
			continue
		}
		if binding, ok := issuerClientBindings[handler]; ok {
			if err := checkIssuerClientMethod(functions[binding.sdk], binding, verb, resource); err != nil {
				t.Errorf("%s: %v", binding.sdk, err)
			}
			continue
		}
		operation := methods[method+"WithContext"]
		if !strings.Contains(methods[method], "return c."+method+"WithContext(context.Background()") {
			t.Errorf("%s wrapper no longer delegates", method)
		}
		symbol := "http.Method" + verb[:1] + strings.ToLower(verb[1:])
		if !strings.Contains(operation, "http.NewRequestWithContext(ctx, "+symbol+",") &&
			!strings.Contains(operation, "http.NewRequestWithContext(ctx, "+fmt.Sprintf("%q", verb)+",") {
			t.Errorf("%s no longer sends %s with the caller context", method, verb)
		}
		if !strings.Contains(operation, "adminURLPrefix") && !strings.Contains(operation, "\"/admin/") {
			t.Errorf("%s missing administrative prefix", method)
		}
		for _, part := range strings.Split(resource, "/") {
			if part != "" && !strings.HasPrefix(part, "{") && !strings.Contains(operation, part) {
				t.Errorf("%s no longer addresses %s", method, resource)
			}
		}
		for _, s := range []string{"resp.StatusCode", "readAdminError(", "generateAdminToken("} {
			if !strings.Contains(operation, s) {
				t.Errorf("%s missing %s", method, s)
			}
		}
		if verb != "DELETE" && !strings.Contains(operation, "readJSON(") && !strings.Contains(operation, "readProtoJSON(") {
			t.Errorf("%s response no longer decoded", method)
		}
	}
	for _, name := range []string{"GetAdmins", "GetProvisioners"} {
		body := methods[name+"WithContext"]
		for _, part := range []string{name + "PaginateWithContext(ctx,", "page.NextCursor", "collectAdminPages("} {
			if !strings.Contains(body, part) {
				t.Errorf("%s dropped pagination step %s", name, part)
			}
		}
	}
	if !strings.Contains(methods["IsEnabledWithContext"], "http.NewRequestWithContext(ctx, http.MethodGet,") {
		t.Error("administrative discovery must use the caller context")
	}
	if err := checkIssuerAdminTransport(methods["issuerAdminCall"]); err != nil {
		t.Error(err)
	}
}
