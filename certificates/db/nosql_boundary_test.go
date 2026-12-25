// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var sqlProgram = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.-])(?:psql|mysql|mysqladmin|mysqlcheck|mysqldump|mariadb|mariadb-dump|mysqlsh|pg_dumpall|pg_restore|pg_dump)(?:\.exe)?(?:$|[^A-Za-z0-9_.-])`)

// Follow simple file-local aliases and constants without executing the
// program. Values constructed at run time are outside this lexical check.
func localSQLBindings(file *ast.File) map[string]ast.Expr {
	bindings := make(map[string]ast.Expr)
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.ValueSpec:
			if len(n.Values) == len(n.Names) {
				for i, name := range n.Names {
					bindings[name.Name] = n.Values[i]
				}
			}
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i, expr := range n.Lhs {
					if name, ok := expr.(*ast.Ident); ok {
						bindings[name.Name] = n.Rhs[i]
					}
				}
			}
		}
		return true
	})
	return bindings
}

func resolveSQLBinding(expr ast.Expr, bindings map[string]ast.Expr) ast.Expr {
	for i := 0; i < len(bindings); i++ {
		id, ok := expr.(*ast.Ident)
		if !ok || bindings[id.Name] == nil {
			break
		}
		expr = bindings[id.Name]
	}
	return expr
}

// Inspect every source variant, including tests and disabled build tags.
// A driver import can register itself even when its name is blank.
func checkSQLBoundary(name string, src []byte) error {
	file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	aliases := map[string]bool{}
	commands := map[string]bool{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return err
		}
		if path == "os/exec" {
			name := "exec"
			if spec.Name != nil {
				name = spec.Name.Name
			}
			if name == "." {
				return fmt.Errorf("uninspectable command import")
			}
			commands[name] = true
		}
		for _, root := range []string{
			"github.com/jackc/pgproto3", "github.com/jackc/pgtype", "github.com/jackc/puddle",
			"github.com/go-sql-driver/mysql", "github.com/jackc/pgx", "github.com/jackc/pgconn",
			"github.com/lib/pq", "github.com/jmoiron/sqlx", "github.com/go-pg/pg",
			"gorm.io", "database/sql/driver"} {
			if path == root || strings.HasPrefix(path, root+"/") {
				return fmt.Errorf("driver import %q outside nosql", path)
			}
		}
		if path == "github.com/smallstep/nosql/sqltest" && !strings.HasSuffix(name, "_test.go") {
			return fmt.Errorf("test-only SQL fixture in production")
		}
		if path == "database/sql" {
			alias := "sql"
			if spec.Name != nil {
				alias = spec.Name.Name
			}
			if alias == "." || alias == "_" {
				return fmt.Errorf("uninspectable SQL import")
			}
			aliases[alias] = true
		}
	}
	if len(aliases) == 0 && len(commands) == 0 {
		return nil
	}
	// NSS stores browser keys and certificates in local SQLite files.
	// Permit only its fixed SQLite constructor, never a variable driver.
	var bindings map[string]ast.Expr
	if len(commands) != 0 {
		bindings = localSQLBindings(file)
	}
	nss := name == "crypto/nssdb/nssdb.go"
	sqlite := make(map[*ast.SelectorExpr]bool)
	ast.Inspect(file, func(node ast.Node) bool {
		switch v := node.(type) {
		case *ast.CallExpr:
			if sel, ok := resolveSQLBinding(v.Fun, bindings).(*ast.SelectorExpr); ok {
				id, named := sel.X.(*ast.Ident)
				if named && commands[id.Name] && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext") {
					index := 0
					if sel.Sel.Name == "CommandContext" {
						index++
					}
					for i := index; i < len(v.Args); i++ {
						arg, ok := resolveSQLBinding(v.Args[i], bindings).(*ast.BasicLit)
						if !ok || arg.Kind != token.STRING {
							continue
						}
						value, _ := strconv.Unquote(arg.Value)
						if sqlProgram.MatchString(value) {
							err = fmt.Errorf("direct SQL command outside nosql")
							return false
						}
					}
				}
			}
			if nss && len(v.Args) == 2 {
				sel, ok := v.Fun.(*ast.SelectorExpr)
				lit, isString := v.Args[0].(*ast.BasicLit)
				if ok && sel.Sel.Name == "Open" && isString && lit.Value == "\"sqlite\"" {
					sqlite[sel] = true
				}
			}
		case *ast.SelectorExpr:
			id, ok := v.X.(*ast.Ident)
			if !ok || !aliases[id.Name] {
				return true
			}
			field := v.Sel.Name
			if field == "ErrNoRows" || nss && (field == "Rows" || field == "DB" || field == "Null" || field == "NullInt64" || sqlite[v]) {
				return true
			}
			err = fmt.Errorf("database/sql.%s outside the storage adapter", field)
		}
		return err == nil
	})
	return err
}

func TestNoSQLBoundary(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "third_party", "nosql", "go.mod")); err != nil {
		t.Fatal("full local nosql checkout required")
	}
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if d.IsDir() {
			switch name {
			case ".git", ".codex-cache", "third_party/nosql":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := checkSQLBoundary(name, data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		seen++
		return nil
	})
	if err != nil || seen == 0 {
		t.Fatalf("SQL boundary inspection incomplete, %d sources: %v", seen, err)
	}
	t.Logf("%d Go files checked", seen)
}

func TestNoSQLBoundaryRejectsDirectAccess(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"app.go", `import _ "github.com/go-sql-driver/mysql"`},
		{"app.go", `import "os/exec"
 const cmd="mysqlcheck"
 func f(){ run:=exec.Command;run(cmd) }`},
		{"app.go", `import ex "os/exec"
 var cmd=ex.Command("sh","-c","$(psql\t-d test)")`},
		{"app.go", `import "os/exec"
 var cmd=exec.Command("sh","-c","(mariadb-dump)\n")`},
		{"newroot/app.go", `import "os/exec"
 var cmd=exec.Command("docker","exec","db","psql")`},
		{"newroot/app.go", `import "os/exec"
 var cmd=exec.Command("env","pg_restore")`},
		{"newroot/app.go", `import "os/exec"
 var cmd=exec.Command("sh","-c","mariadb --help")`},
		{"newroot/app.go", `import _ "github.com/jackc/pgproto3/v2"`},
		{"newroot/app_test.go", `import osproc "os/exec"
 var cmd = osproc.Command("/usr/bin/psql")`},
		{"app.go", `import "os/exec"
 var cmd = exec.CommandContext(ctx, "sh", "-c", "mysql --version")`},
		{"app.go", `import x "github.com/jackc/pgx/v5/stdlib"`},
		{"app.go", `import "github.com/smallstep/nosql/sqltest"`},
		{"app_test.go", `import . "database/sql"`},
		{"app_test.go", `import s "database/sql"
 var open = s.Open`},
		{"crypto/nssdb/nssdb.go", `import s "database/sql"
 func f(){s.Open("pgx","")}`},
	} {
		if err := checkSQLBoundary(tc.name, []byte("package test\n"+tc.body)); err == nil {
			t.Errorf("accepted %s", tc.body)
		}
	}
}
