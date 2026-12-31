// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"go/ast"
	"go/token"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type commandCode struct {
	pkg  string
	file *ast.File
	node ast.Node
}

type commandInputs struct {
	symbols  map[string]commandCode
	commands []commandCode
}

func newCommandInputs() *commandInputs {
	return &commandInputs{symbols: make(map[string]commandCode)}
}

func attribute(lit *ast.CompositeLit, name string) ast.Expr {
	for _, e := range lit.Elts {
		if p, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := p.Key.(*ast.Ident); ok && k.Name == name {
				return p.Value
			}
		}
	}
	return nil
}

func stringValue(expr ast.Expr) string {
	if x, ok := expr.(*ast.BasicLit); ok && x.Kind == token.STRING {
		s, err := strconv.Unquote(x.Value)
		if err == nil {
			return s
		}
	}
	return ""
}

func (i *commandInputs) record(base, rel string, file *ast.File) {
	// The interactive CLI is native. Its handlers must resolve to native
	// implementations even when a same-named refusal exists for WebAssembly.
	if strings.HasSuffix(rel, "_wasm.go") {
		return
	}
	pkg := path.Join(base, path.Dir(rel))
	for _, d := range file.Decls {
		switch decl := d.(type) {
		case *ast.FuncDecl:
			if decl.Recv != nil {
				receiver := strings.TrimPrefix(wireText(token.NewFileSet(), decl.Recv.List[0].Type), "*")
				i.symbols[pkg+"."+receiver+"."+decl.Name.Name] = commandCode{pkg, file, decl.Body}
			} else {
				i.symbols[pkg+"."+decl.Name.Name] = commandCode{pkg, file, decl.Body}
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				if v, ok := spec.(*ast.ValueSpec); ok {
					for j, name := range v.Names {
						if j < len(v.Values) {
							i.symbols[pkg+"."+name.Name] = commandCode{pkg, file, v.Values[j]}
						}
					}
				}
			}
		}
	}
	if !strings.HasPrefix(pkg, "cli/command/") {
		return
	}
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if ok && attribute(lit, "Action") != nil && attribute(lit, "Name") != nil {
			// An explicitly named request DTO can have Name and Action fields as well.
			if typ, explicit := lit.Type.(*ast.SelectorExpr); explicit && typ.Sel.Name != "Command" {
				return true
			}
			i.commands = append(i.commands, commandCode{pkg, file, lit})
		}
		return true
	})
}

func (c commandCode) resolve(x ast.Expr) string {
	switch n := x.(type) {
	case *ast.Ident:
		return c.pkg + "." + n.Name
	case *ast.SelectorExpr:
		p := wireImport(c.file, n.X)
		const project = "github.com/BorealCryptosystems/bigfoot-ca/"
		if strings.HasPrefix(p, project) {
			return strings.TrimPrefix(p, project) + "." + n.Sel.Name
		}
	}
	return ""
}

func (c commandCode) with(n ast.Node) commandCode { c.node = n; return c }

// Inspect just the flag definitions referenced by this command. In particular,
// a shared flags.Root does not imply that every subcommand accepts --root.
func (i *commandInputs) flags(c commandCode, found map[string]bool, seen map[ast.Node]bool) {
	if c.node == nil || seen[c.node] {
		return
	}
	seen[c.node] = true
	ast.Inspect(c.node, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CompositeLit:
			if k, ok := v.Type.(*ast.SelectorExpr); ok && strings.HasSuffix(k.Sel.Name, "Flag") {
				if name := stringValue(attribute(v, "Name")); name != "" {
					found[name] = true
				}
				return false
			}
		case *ast.Ident:
			if v.Obj != nil {
				if a, ok := v.Obj.Decl.(*ast.AssignStmt); ok && len(a.Rhs) == len(a.Lhs) {
					for index, lhs := range a.Lhs {
						if varName, ok := lhs.(*ast.Ident); ok && varName.Obj == v.Obj {
							i.flags(c.with(a.Rhs[index]), found, seen)
						}
					}
					return false
				}
			}
		}
		if e, ok := n.(ast.Expr); ok {
			if ref, ok := i.symbols[c.resolve(e)]; ok {
				i.flags(ref, found, seen)
				return false
			}
		}
		return true
	})
}

func actionBody(e ast.Expr) ast.Expr {
	if call, ok := e.(*ast.CallExpr); ok && len(call.Args) > 0 {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "ActionFunc" || sel.Sel.Name == "InjectContext") {
			return call.Args[len(call.Args)-1]
		}
	}
	return e
}

func isCommandContext(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	if !ok {
		return false
	}
	if id.Obj != nil {
		if field, ok := id.Obj.Decl.(*ast.Field); ok {
			return wireText(token.NewFileSet(), field.Type) == "*cli.Context"
		}
	}
	return id.Name == "currentContext" || id.Name == "clictx" || id.Name == "ctx" || id.Name == "cmd"
}

// Follow named helpers in this package or an explicitly imported CLI package.
// Do not borrow reads from unrelated commands with a same-named function.
func (i *commandInputs) read(c commandCode, found map[string]string, visited map[ast.Node]bool, owner string) {
	if c.node == nil || visited[c.node] {
		return
	}
	visited[c.node] = true
	if owner == "cli/utils.SLHProofPolicy" && i.has(owner, "ctx.Int64(limit.flag)") {
		ast.Inspect(c.node, func(n ast.Node) bool {
			if lit, ok := n.(*ast.CompositeLit); ok && lit.Type == nil && len(lit.Elts) == 2 {
				if f := stringValue(lit.Elts[0]); strings.HasPrefix(f, "slh-proof-max-") {
					found[f] = owner
				}
			}
			return true
		})
	}
	ast.Inspect(c.node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && len(call.Args) == 1 && isCommandContext(sel.X) {
			switch sel.Sel.Name {
			case "String", "StringSlice", "Int", "Int64", "Uint", "Uint64", "Duration", "Bool", "BoolT", "Float64", "Generic", "IntSlice", "GlobalString", "GlobalBool", "IsSet":
				if name := stringValue(call.Args[0]); name != "" {
					found[name] = owner
				}
			}
		}
		next := c.resolve(call.Fun)
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if next == "cli/flags.FirstStringOf" && len(call.Args) > 1 && i.has(next, "ctx.String(f)") {
				for _, a := range call.Args[1:] {
					if opt := stringValue(a); opt != "" {
						found[opt] = next
					}
				}
			}
			if id, ok := sel.X.(*ast.Ident); ok {
				switch id.Name + "." + sel.Sel.Name {
				case "flow.GenerateSSHToken", "flow.GenerateToken", "flow.GetClient", "flow.GenerateIdentityToken", "flow.PrepareCertificateAuthorization", "flow.CreateAuthorizedSignRequest":
					next = "cli/utils/cautils.CertificateFlow." + sel.Sel.Name
					if owner == "cli/command/ca.revokeCertificateAction" {
						next = "cli/command/ca.revokeFlow." + sel.Sel.Name
					}
				case "af.GetCertificate":
					next = "cli/utils/cautils.acmeFlow.GetCertificate"
				case "pemutil.ToFile":
					if i.has("cli/internal/cmd.newApp", "pemutil.WriteFile = fileutil.WriteFile") {
						next = "cli-utils/fileutil.WriteFile"
					}
				}
				if id.Obj != nil {
					if field, ok := id.Obj.Decl.(*ast.Field); ok {
						typ := field.Type
						if pointer, ok := typ.(*ast.StarExpr); ok {
							typ = pointer.X
						}
						if receiver, ok := typ.(*ast.Ident); ok {
							candidate := c.pkg + "." + receiver.Name + "." + sel.Sel.Name
							if _, exists := i.symbols[candidate]; exists {
								next = candidate
							}
						}
					}
				}
			}
		}
		if next != "" {
			if ref, ok := i.symbols[next]; ok {
				i.read(ref, found, visited, next)
			}
		}
		return true
	})
}

func (i *commandInputs) has(key, part string) bool {
	c, ok := i.symbols[key]
	return ok && strings.Contains(wireText(token.NewFileSet(), c.node), part)
}

type actionOptions struct {
	id       string
	declared []string
	reads    map[string]string
}

func (i *commandInputs) inspect(c commandCode) actionOptions {
	lit := c.node.(*ast.CompositeLit)
	name := stringValue(attribute(lit, "Name"))
	action := actionBody(attribute(lit, "Action"))
	reads := make(map[string]string)
	key := c.resolve(action)
	label := key
	if key == "" {
		label = c.pkg + ".inline"
	}
	decl := make(map[string]bool)
	i.flags(c.with(attribute(lit, "Flags")), decl, make(map[ast.Node]bool))

	if key == "cli/command/ca.retrieveOrderAction" {
		i.recoveryFlags(decl)
	}
	group := ""
	switch {
	case strings.HasPrefix(c.pkg+"/", "cli/command/ca/"):
		group = "cli/command/ca"
	case c.pkg == "cli/command/ssh":
		group = "cli/command/ssh"
	}
	if group != "" && decl["ca-url"] && !slices.Contains([]string{"init", "bootstrap", "health"}, name) {
		if i.has("cli/utils/cautils.registerServiceFlags", "cmd.Flags = append(cmd.Flags, TransportFlags()...)") && i.has(group+".init", "cautils.RegisterServiceFlags(cmd.Subcommands)") {
			i.flags(i.symbols["cli/utils/cautils.TransportFlags"], decl, make(map[ast.Node]bool))
		}
	}
	visited := make(map[ast.Node]bool)
	if ref, ok := i.symbols[key]; ok {
		i.read(ref, reads, visited, key)
	} else {
		i.read(c.with(action), reads, visited, label)
	}
	if attribute(lit, "Before") == nil && i.has("cli-utils/command.Register", "step.SetEnvVar(&c)") && i.has("cli-utils/step.SetEnvVar", "c.Before = getConfigVars") && i.has("cli-utils/step.SetEnvVar", "SetEnvVar(&c.Subcommands[i])") {
		const hook = "cli-utils/step.getConfigVars"
		i.read(i.symbols[hook], reads, visited, hook)
	}
	var flags []string
	for f := range decl {
		flags = append(flags, f)
	}
	slices.Sort(flags)
	return actionOptions{id: label + "/" + name, declared: flags, reads: reads}
}

// Order retrieval intentionally borrows a subset of certificate flags. Check
// the selected aliases against the actual definitions, not a second list.
func (i *commandInputs) recoveryFlags(decl map[string]bool) {
	const src = "cli/command/ca.retrieveOrderCommand"
	fn := i.symbols[src]
	if fn.node == nil {
		return
	}
	all := make(map[string]bool)
	for _, c := range i.commands {
		if c.pkg == "cli/command/ca" && stringValue(attribute(c.node.(*ast.CompositeLit), "Name")) == "certificate" {
			i.flags(c.with(attribute(c.node.(*ast.CompositeLit), "Flags")), all, make(map[ast.Node]bool))
		}
	}
	ast.Inspect(fn.node, func(n ast.Node) bool {
		if cc, ok := n.(*ast.CaseClause); ok && strings.Contains(wireText(token.NewFileSet(), cc), "append(cmd.Flags, flag)") {
			for _, v := range cc.List {
				name := stringValue(v)
				for f := range all {
					if strings.Split(f, ",")[0] == name {
						decl[f] = true
					}
				}
			}
		}
		return true
	})
	if i.has(src, "cautils.TransportFlags()") {
		i.flags(i.symbols["cli/utils/cautils.TransportFlags"], decl, make(map[ast.Node]bool))
	}
}

func (i *commandInputs) managedActions(c commandCode, op actionOptions) []actionOptions {
	var list []actionOptions
	src := i.symbols[c.pkg+".ManagementCommand"]
	if src.node == nil {
		return nil
	}
	ast.Inspect(src.node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || src.resolve(call.Fun) != c.pkg+".managed" || len(call.Args) < 4 {
			return true
		}
		entry := actionOptions{id: c.pkg + "." + stringValue(call.Args[2]) + "/" + stringValue(call.Args[0]), reads: op.reads, declared: slices.Clone(op.declared)}
		extras := make(map[string]bool)
		for _, v := range call.Args[4:] {
			i.flags(src.with(v), extras, make(map[ast.Node]bool))
		}
		for name := range extras {
			entry.declared = append(entry.declared, name)
		}
		slices.Sort(entry.declared)
		list = append(list, entry)
		return false
	})
	return list
}

func (o actionOptions) missing() []string {
	var missing []string
	for _, f := range o.declared {
		ok := false
		for _, a := range strings.Split(f, ",") {
			if o.reads[strings.TrimSpace(a)] != "" {
				ok = true
				break
			}
		}
		if !ok {
			missing = append(missing, f)
		}
	}
	return missing
}

func (i *commandInputs) check(t *testing.T) {
	t.Helper()
	var actual []string
	registered := make(map[string]bool)
	i.checkAdminDispatch(t)
	i.checkAccountDispatch(t)
	for _, c := range i.commands {
		base := i.inspect(c)
		if base.id == "cli/command/ca.inline/declare" {
			flags := make(map[string]bool)
			i.guidedOptions(t, c.pkg+".issuerDeclareCommand", "declare", flags, base.reads)
			for flag := range flags {
				base.declared = append(base.declared, flag)
			}
			slices.Sort(base.declared)
		}
		ops := []actionOptions{base}
		if strings.HasSuffix(base.id, "/") {
			ops = i.issuerActions(t, c, base)
			if len(ops) == 0 {
				ops = i.managedActions(c, base)
			}
			if len(ops) == 0 {
				t.Errorf("unresolved command name in %s (%s)", base.id, wireText(token.NewFileSet(), c.node))
			}
		}
		for _, op := range ops {
			if m := op.missing(); len(m) > 0 {
				t.Errorf("%s: unchecked %s", op.id, strings.Join(m, " "))
			}
			for _, flag := range op.declared {
				for _, spelling := range strings.Split(flag, ",") {
					registered[strings.TrimSpace(spelling)] = true
				}
			}
			row := strings.TrimPrefix(op.id, "cli/command/")
			for _, flag := range op.declared {
				row += " " + strings.ReplaceAll(flag, ", ", ",")
			}
			actual = append(actual, row)
		}
	}
	data, err := os.ReadFile("testdata/cli-options.txt")
	if err != nil {
		t.Fatal(err)
	}
	expected := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(data), "\r", "")), "\n")
	if err := compareBindings(actual, expected); err != nil {
		t.Errorf("command/action/alias changed: %v", err)
	}
	for _, name := range strings.Fields("force client-cert client-key client-key-password-file expected-eku authorization-file order-file new-account-file acme-challenge root ca-root kem-enrollment retrieve-order previous-certificate order-json check-crl target-chain signature-policy kem-policy disable-kem disable-signature-policy") {
		if !registered[name] {
			t.Errorf("no command exposes --%s", name)
		}
	}
}

func TestOptionBelongsToAction(t *testing.T) {
	_, f := fixtureAST(t, `package fixture
 func changed(c *cli.Context)error{return issue(c)}
 func issue(c *cli.Context)error{use(otherClient.String("target"));return nil}
 func other(c *cli.Context)error{ use(c.String("target"));return nil }
 func commands(){
  _=cli.Command{Name:"issue",Flags:[]cli.Flag{cli.StringFlag{Name:"target,t"}}, Action:cli.ActionFunc(changed)}
  _=cli.Command{Name:"show",Flags:[]cli.Flag{cli.StringFlag{Name:"target,t"}}, Action:cli.ActionFunc(other)}
 }`)
	inputs := newCommandInputs()
	inputs.record("cli", "command/probe/commands.go", f)
	if len(inputs.commands) != 2 {
		t.Fatal("fixture missing commands")
	}
	for j, c := range inputs.commands {
		op := inputs.inspect(c)
		if len(op.missing()) != 1-j {
			t.Fatalf("cross-command read accepted for %s", op.id)
		}
	}
}

// A remote adapter shares the existing CRUD interface with the local store.
// Follow the foreground context through both the adapter and direct commands.
func (i *commandInputs) checkAdminDispatch(t *testing.T) {
	t.Helper()
	const command = "cli/command/ca/"
	require := func(key, call string) {
		if !i.has(key, call) {
			t.Errorf("%s no longer forwards %s", key, call)
		}
	}
	for key, method := range map[string]string{
		"admin.addAction": "CreateAdmin", "admin.removeAction": "RemoveAdmin", "admin.updateAction": "UpdateAdmin",
		"admin.listAction": "GetAdmins", "admin.getAction": "GetAdmin", "admin.toCLI": "GetProvisioner",
		"acme/eab.addAction": "CreateExternalAccountKey", "acme/eab.listAction": "GetExternalAccountKeysPaginate", "acme/eab.removeAction": "RemoveExternalAccountKey",
		"provisioner.listAction": "GetProvisioners",
	} {
		require(command+key, "."+method+"WithContext(requestCtx")
	}
	for _, name := range []string{"provisioner", "provisioner/webhook"} {
		require(command+name+".newCRUDClient", "NewRemoteProvisionerClient(requestCtx, cliCtx)")
	}
	for _, method := range []string{"GetProvisioner", "CreateProvisioner", "UpdateProvisioner", "RemoveProvisioner", "CreateProvisionerWebhook", "UpdateProvisionerWebhook", "DeleteProvisionerWebhook"} {
		require("cli/utils/cautils.RemoteProvisionerClient."+method, "."+method+"WithContext(c.ctx,")
	}
	for _, scope := range []string{"Authority", "Provisioner", "ACME"} {
		for action, op := range map[string]string{"retrieveAndInitializePolicy": "Create", "updatePolicy": "Update", "removeAction": "Remove", "viewAction": "Get"} {
			require(command+"policy/actions."+action, "."+op+scope+"PolicyWithContext(ctx")
		}
	}
}

// The same factory serves account, authorization and order commands. A
// validation-only read elsewhere in that function cannot replace dispatch.
func (i *commandInputs) checkAccountDispatch(t *testing.T) {
	t.Helper()
	const fn = "cli/command/ca/acme.managed"
	for _, step := range []string{
		`case "update": contacts := append([]string{}, cmd.StringSlice("contact")...)`,
		"client.UpdateGenericACMEAccountContext(ctx, contacts)",
		`case "deactivate": account, err = client.DeactivateGenericACMEAccountContext(ctx)`,
		`case "rotate-key": account, err = cautils.RotateManagedAccount(ctx, cmd, client)`,
		`if name == "list" { orders, err := client.GetAccountOrdersContext(ctx)`,
		`cautils.ReadManagedOrderReference(cmd.String("order-file"))`,
		"client.ReadManagedOrderContext(ctx, ref)",
		`case "authorization": ref, err := cautils.ReadManagedOrderReference(cmd.String("authorization-file"))`,
		`if name == "deactivate" { authorization, err = client.DeactivateGenericAuthorizationContext(ctx, ref)`,
		"else { authorization, err = client.GetGenericAuthorizationContext(ctx, ref)",
	} {
		if !i.has(fn, step) {
			t.Errorf("managed ACME branch no longer dispatches %s", step)
		}
	}
}
