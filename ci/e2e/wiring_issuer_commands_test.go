// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"go/token"
	"slices"
	"strings"
	"testing"
)

// Evaluate only literal command-name predicates used by the local factory.
// Unknown conditions remain unknown; they cannot silently remove a flag.
func commandNameCondition(expr ast.Expr, name string) (bool, bool) {
	condition, ok := expr.(*ast.BinaryExpr)
	if !ok {
		return false, false
	}
	if condition.Op == token.LAND || condition.Op == token.LOR {
		a, knownA := commandNameCondition(condition.X, name)
		b, knownB := commandNameCondition(condition.Y, name)
		if !knownA || !knownB {
			return false, false
		}
		if condition.Op == token.LAND {
			return a && b, true
		}
		return a || b, true
	}
	id, ok := condition.X.(*ast.Ident)
	value := stringValue(condition.Y)
	if !ok || id.Name != "name" || value == "" {
		return false, false
	}
	switch condition.Op {
	case token.EQL:
		return name == value, true
	case token.NEQ:
		return name != value, true
	default:
		return false, false
	}
}

func (i *commandInputs) issuerFactoryFlags(c commandCode, name string, found map[string]bool) {
	block, ok := c.node.(*ast.BlockStmt)
	if !ok {
		i.flags(c, found, make(map[ast.Node]bool))
		return
	}
	for _, statement := range block.List {
		if _, ok := statement.(*ast.ReturnStmt); ok {
			continue
		}
		if branch, ok := statement.(*ast.IfStmt); ok {
			if value, known := commandNameCondition(branch.Cond, name); known {
				if value {
					i.issuerFactoryFlags(c.with(branch.Body), name, found)
				} else if branch.Else != nil {
					i.issuerFactoryFlags(c.with(branch.Else), name, found)
				}
				continue
			}
		}
		i.flags(c.with(statement), found, make(map[ast.Node]bool))
	}
}

// Expand these bounded, project-owned factories at their literal call sites.
// The resulting rows still undergo the ordinary declared/read flag check and
// the frozen command manifest comparison. No production command is executed.
func (i *commandInputs) issuerActions(t *testing.T, c commandCode, base actionOptions) []actionOptions {
	t.Helper()
	owner := ""
	for _, name := range []string{"issuerOperation", "issuerLocalCommand", "issuerBootstrapCommand"} {
		fn, ok := i.symbols[c.pkg+"."+name]
		if !ok {
			continue
		}
		ast.Inspect(fn.node, func(n ast.Node) bool {
			if n == c.node {
				owner = name
			}
			return true
		})
	}
	if owner == "" {
		return nil
	}
	var result []actionOptions
	for symbol, source := range i.symbols {
		if !strings.HasPrefix(symbol, c.pkg+".") {
			continue
		}
		ast.Inspect(source.node, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			callee := source.resolve(call.Fun)
			isKeys := owner == "issuerLocalCommand" && callee == c.pkg+".keysLocalCommand"
			if callee != c.pkg+"."+owner && !isKeys {
				return true
			}
			name := stringValue(call.Args[0])
			if name == "" {
				if symbol != c.pkg+".keysLocalCommand" {
					t.Errorf("unresolved issuer command in %s", symbol)
				}
				return false
			}
			flags := make(map[string]bool)
			for _, flag := range base.declared {
				flags[flag] = true
			}
			i.issuerFactoryFlags(i.symbols[c.pkg+"."+owner], name, flags)
			reads := make(map[string]string)
			for flag, consumer := range base.reads {
				reads[flag] = consumer
			}
			action := ""
			switch owner {
			case "issuerOperation":
				action = "issuerAction"
				if len(call.Args) < 2 || !i.has(c.pkg+".issuerValues", "ctx.Generic(name)") ||
					!i.has(c.pkg+".issuerOperation", "Name: parameter") ||
					!i.has(c.pkg+".issuerOperation", "issuerAction(ctx, name, parameters)") {
					t.Errorf("issuer parameter forwarding changed")
					return false
				}
				for _, arg := range call.Args[2:] {
					parameter := stringValue(arg)
					if parameter == "" {
						t.Errorf("nonliteral issuer parameter in %s", symbol)
						continue
					}
					flags[parameter] = true
					reads[parameter] = c.pkg + ".issuerValues"
				}
			case "issuerLocalCommand":
				if len(call.Args) < 4 {
					t.Errorf("missing local issuer action in %s", symbol)
					return false
				}
				action = strings.TrimPrefix(source.resolve(call.Args[3]), c.pkg+".")
				for _, extra := range call.Args[4:] {
					i.flags(source.with(extra), flags, make(map[ast.Node]bool))
				}
			case "issuerBootstrapCommand":
				action = "issuerBootstrapAction"
				if !i.has(c.pkg+".issuerBootstrapCommand", "issuerBootstrapAction(ctx, name)") {
					t.Errorf("issuer preparation dispatch changed")
				}
			}
			fn, ok := i.symbols[c.pkg+"."+action]
			if !ok || action == "" {
				t.Errorf("issuer command %s has no action %s", name, action)
				return false
			}
			i.read(fn, reads, make(map[ast.Node]bool), c.pkg+"."+action)
			op := actionOptions{id: c.pkg + "." + action + "/" + name, reads: reads}
			for flag := range flags {
				op.declared = append(op.declared, flag)
			}
			slices.Sort(op.declared)
			result = append(result, op)
			return false
		})
	}
	return result
}

func TestIssuerCommandNamePredicates(t *testing.T) {
	_, tree := fixtureAST(t, `package fixture
func command(){
 if name == "prepare-next" || name == "publish-next-crl" {}
 if name != "prepare-first" && name != "prepare-next" {}
 if unrelated == "prepare-next" {}
}`)
	body := tree.Decls[0].(*ast.FuncDecl).Body.List
	for _, tc := range []struct {
		index        int
		name         string
		value, known bool
	}{
		{0, "prepare-next", true, true}, {0, "activate-first", false, true},
		{1, "prepare-next", false, true}, {1, "publish-next-crl", true, true},
		{2, "prepare-next", false, false},
	} {
		got, known := commandNameCondition(body[tc.index].(*ast.IfStmt).Cond, tc.name)
		if got != tc.value || known != tc.known {
			t.Errorf("case %d %s: got %v/%v, want %v/%v", tc.index, tc.name, got, known, tc.value, tc.known)
		}
	}
}

func TestIssuerFactoryDoesNotBorrowActionFlags(t *testing.T) {
	_, tree := fixtureAST(t, `package fixture
func issuerBootstrapCommand(name string) cli.Command {
 flags:=[]cli.Flag{cli.BoolFlag{Name:"offline"}}
 if name == "publish-next-crl" {flags=append(flags,cli.StringFlag{Name:"scope"})}
 return cli.Command{Name:name,Flags:flags,Action:unrelated}
}
func unrelated(){other:=cli.StringFlag{Name:"foreign"};use(other)}`)
	i := newCommandInputs()
	i.record("cli", "command/ca/fixture.go", tree)
	for _, name := range []string{"prepare-next", "publish-next-crl"} {
		found := make(map[string]bool)
		i.issuerFactoryFlags(i.symbols["cli/command/ca.issuerBootstrapCommand"], name, found)
		if !found["offline"] || found["foreign"] || found["scope"] != (name == "publish-next-crl") {
			t.Errorf("incorrect flag set for %s: %v", name, found)
		}
	}
}

func TestCommandReceiverReadsStayScoped(t *testing.T) {
	_, tree := fixtureAST(t, `package fixture
func(f *Flow) Start(ctx *cli.Context){f.readToken(ctx)}
func(f *Flow) readToken(ctx *cli.Context){use(ctx.String("token"))}
func(f *Other) readToken(ctx *cli.Context){use(ctx.String("foreign"))}`)
	i := newCommandInputs()
	i.record("cli", "utils/cautils/fixture.go", tree)
	key := "cli/utils/cautils.Flow.Start"
	reads := make(map[string]string)
	i.read(i.symbols[key], reads, make(map[ast.Node]bool), key)
	if reads["token"] == "" || reads["foreign"] != "" {
		t.Errorf("receiver-specific reads lost: %v", reads)
	}
}
