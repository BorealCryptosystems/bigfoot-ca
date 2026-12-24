// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"os"
	"slices"
	"strings"
	"testing"
)

// Only the reviewed set of named declarations may inherit a component policy.
// Sorting preserves platform alternatives and repeated init functions. The
// digest covers names and receivers, not implementations or runtime behavior.
// On drift, compare the candidate's function rows with the previous report
// before updating the affected package and its exposure decisions.
func groupDigest(symbols []string) string {
	names := slices.Clone(symbols)
	slices.Sort(names)
	sum := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return hex.EncodeToString(sum[:])
}

func checkReviewedGroups(t *testing.T, symbols map[string][]string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile("testdata/function-groups.txt")
	if err != nil {
		t.Fatal(err)
	}
	expected := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || expected[fields[0]] != "" {
			t.Fatalf("invalid or duplicate package review %q", line)
		}
		expected[fields[0]] = fields[1]
	}
	reviewed := make(map[string]bool)
	for pkg, names := range symbols {
		got := groupDigest(names)
		if expected[pkg] != got {
			t.Errorf("review required for %s: declaration digest %s, expected %s", pkg, got, expected[pkg])
			continue
		}
		reviewed[pkg] = true
	}
	for pkg := range expected {
		if len(symbols[pkg]) == 0 {
			t.Errorf("reviewed package disappeared: %s", pkg)
		}
	}
	return reviewed
}

func TestFunctionalInventoryRequiresReviewForChangedGroup(t *testing.T) {
	approved := groupDigest([]string{"init", "open", "proof.check"})
	if groupDigest([]string{"proof.check", "open", "init"}) != approved {
		t.Fatal("declaration order affected the inventory")
	}
	for _, names := range [][]string{
		{"init", "open", "proof.check", "newOperation"},
		{"init", "open", "another.check"},
		{"init", "open"},
		{"init", "init", "open", "proof.check"},
	} {
		if groupDigest(names) == approved {
			t.Errorf("unchanged digest for modified declarations %v", names)
		}
	}
	files, f := fixtureAST(t, "package helper\nfunc newOperation(){}")
	r := functionReview{}
	if d := r.classify("certificates/other", "", f.Decls[0].(*ast.FuncDecl), files); d.class != unwired {
		t.Errorf("unreviewed helper inherited a policy: %v", d)
	}
}
