// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

type issuerClientBinding struct {
	sdk, verb, route, expression, query, input string
}

var guidedBindings = map[string]struct{ sdk, verb, route, expression string }{
	`issuerPlans("plan")`:   {"CreateIssuerPlanWithContext", "POST", "/issuer-plans", `ctx, http.MethodPost, "issuer-plans", in.Name, uuid.Nil, in`},
	`issuerPlans("read")`:   {"GetIssuerPlanWithContext", "GET", "/issuer-plans/{id}", `ctx, http.MethodGet, "issuer-plans/"+name, name, uuid.Nil, nil`},
	`issuerPlans("import")`: {"ImportIssuerPlanWithContext", "POST", "/issuer-plans/{id}/import", `ctx, http.MethodPost, "issuer-plans/"+id.String()+"/import", in.Name, id, in`},
	`issuerPlans("apply")`:  {"ApplyIssuerPlanWithContext", "POST", "/issuer-plans/{id}/apply", `ctx, http.MethodPost, "issuer-plans/"+id.String()+"/apply", in.Name, id, in`},
}

var issuerClientBindings = map[string]issuerClientBinding{
	"issuerPopulations":   {"PopulationWithContext", "POST", "/issuer-populations", `"issuer-populations"`, "nil", "in"},
	"issuerCurrent":       {"GetIssuerRevisionWithContext", "GET", "/issuer-revisions/current", `"issuer-revisions/current"`, "q", "nil"},
	"issuerChange(false)": {"ValidateIssuerRevisionWithContext", "POST", "/issuer-revisions/validate", `"issuer-revisions/validate"`, "nil", "in"},
	"issuerChange(true)":  {"ActivateIssuerRevisionWithContext", "POST", "/issuer-revisions/activate", `"issuer-revisions/activate"`, "nil", "in"},
	"keyImpact":           {"GetKeyImpactsWithContext", "GET", "/key-impacts/{id}", `"key-impacts/" + issuance`, "q", "nil"},
	"issuanceStatus":      {"GetIssuanceStatusWithContext", "GET", "/issuances/{id}/status", `"issuances/" + id + "/status"`, "nil", "nil"},
}

func checkIssuerClientMethod(fn *ast.FuncDecl, binding issuerClientBinding, verb, route string) error {
	if verb != binding.verb || route != binding.route {
		return fmt.Errorf("issuer mount differs from %s %s", binding.verb, binding.route)
	}
	if fn == nil || fn.Body == nil || fn.Name.Name != binding.sdk {
		return fmt.Errorf("wrong issuer SDK method")
	}
	want := []string{"ctx", "http.Method" + verb[:1] + strings.ToLower(verb[1:]), binding.expression, binding.query, binding.input, "&out"}
	calls, matching := 0, 0
	returned, wrongReturn := false, false
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.CallExpr:
			if wireText(token.NewFileSet(), n.Fun) != "c.issuerAdminCall" {
				return true
			}
			calls++
			if len(n.Args) != len(want) {
				return true
			}
			for index, arg := range n.Args {
				if wireText(token.NewFileSet(), arg) != want[index] {
					return true
				}
			}
			matching++
		case *ast.ReturnStmt:
			if len(n.Results) == 2 && wireText(token.NewFileSet(), n.Results[1]) == "nil" {
				returned = true
				wrongReturn = wrongReturn || wireText(token.NewFileSet(), n.Results[0]) != "&out"
			}
		}
		return true
	})
	if calls != 1 || matching != 1 || !returned || wrongReturn {
		return fmt.Errorf("issuer request or decoded result is not bound exactly once")
	}
	return nil
}

func checkIssuerAdminTransport(source string) error {
	for _, part := range []string{
		"path.Join(adminURLPrefix, route)", "RawQuery: query.Encode()", "c.generateAdminToken(u)",
		"http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))",
		`req.Header.Set("Authorization", token)`, "c.client.Do(req)",
		"limit := maxClientResponseBytes", `if strings.HasPrefix(route, "issuer-plans/") && response.StatusCode == http.StatusOK`, "limit = authority.IssuerPlanImportLimit", "readLimitedClientBody(response.Body, limit)", "response.Body.Close()",
		"response.StatusCode >= 400", "decodeIssuerAdminError(response, data, route)",
		"response.StatusCode != http.StatusOK", "decodeIssuerAdminSuccess(data, output)",
	} {
		if !strings.Contains(source, part) {
			return fmt.Errorf("issuer transport missing %s", part)
		}
	}
	if strings.Count(source, "c.client.Do(req)") != 1 || strings.Contains(source, ".retryOnError(") {
		return fmt.Errorf("issuer transport must send one request without retry")
	}
	return nil
}

func TestIssuerSDKBindingControl(t *testing.T) {
	const valid = `func (c *AdminClient) ValidateIssuerRevisionWithContext(ctx context.Context, in Request)(*Response,error){
 var out Response
 if err:=c.issuerAdminCall(ctx,http.MethodPost,"issuer-revisions/validate",nil,in,&out);err!=nil{return nil,err}
 return &out,nil
 }`
	binding := issuerClientBindings["issuerChange(false)"]
	for _, tc := range []struct{ name, before, after string }{
		{"valid", "", ""},
		{"activate instead", "issuer-revisions/validate", "issuer-revisions/activate"},
		{"wrong verb", "http.MethodPost", "http.MethodGet"},
		{"ignored context", "issuerAdminCall(ctx,", "issuerAdminCall(context.Background(),"},
		{"foreign request", ",nil,in,&out", ",nil,other,&out"},
		{"foreign decoder", ",&out", ",&other"},
		{"foreign response", "return &out,nil", "return &other,nil"},
		{"early foreign response", "return &out,nil", "if shortcut{return &other,nil};return &out,nil"},
		{"repeated request", "return &out,nil", `c.issuerAdminCall(ctx,http.MethodPost,"issuer-revisions/validate",nil,in,&out);return &out,nil`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, tree := fixtureAST(t, "package fixture\n"+strings.Replace(valid, tc.before, tc.after, 1))
			err := checkIssuerClientMethod(tree.Decls[0].(*ast.FuncDecl), binding, "POST", binding.route)
			if (err != nil) != (tc.before != "") {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
	_, tree := fixtureAST(t, "package fixture\n"+valid)
	if err := checkIssuerClientMethod(tree.Decls[0].(*ast.FuncDecl), binding, "POST", "/issuer-revisions/activate"); err == nil {
		t.Fatal("different mounted operation accepted")
	}
	if err := checkIssuerAdminTransport(""); err == nil {
		t.Fatal("absent transport accepted")
	}
}

func TestIssuerAdminTransportControl(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "../../certificates/ca/issuer_admin_transport.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	source := ""
	for _, declaration := range file.Decls {
		if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Name.Name == "issuerAdminCall" {
			source = wireText(token.NewFileSet(), fn)
		}
	}
	if err := checkIssuerAdminTransport(source); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range [][2]string{
		{"path.Join(adminURLPrefix, route)", "route"},
		{"http.NewRequestWithContext(ctx,", "http.NewRequestWithContext(context.Background(),"},
		{`req.Header.Set("Authorization", token)`, `req.Header.Set("Other", token)`},
		{"limit := maxClientResponseBytes", "limit := int64(0)"},
		{"readLimitedClientBody(response.Body, limit)", "io.ReadAll(response.Body)"},
		{"response.Body.Close()", "other.Body.Close()"},
		{"decodeIssuerAdminSuccess(data, output)", "decodeIssuerAdminSuccess(data, other)"},
		{"c.client.Do(req)", "c.client.Do(other)"},
		{"c.client.Do(req)", "c.client.Do(req); c.client.Do(req)"},
		{"c.client.Do(req)", "c.client.Do(req); c.retryOnError(response)"},
	} {
		if !strings.Contains(source, mutation[0]) {
			t.Fatalf("mutation target absent: %s", mutation[0])
		}
		if err := checkIssuerAdminTransport(strings.Replace(source, mutation[0], mutation[1], 1)); err == nil {
			t.Errorf("altered transport accepted: %s", mutation[1])
		}
	}
}
