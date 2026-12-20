// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestMarkdownHelpUsesApplicationNameAsParent(t *testing.T) {
	app := &cli.App{Name: "bigfoot"}
	cmd := cli.Command{Name: "ca", HelpName: "bigfoot ca", Usage: "manage a CA"}
	path := filepath.Join(t.TempDir(), "ca")
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := markdownHelpCommand(app, cmd, cmd, root, "ca"); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(path, "README.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "parent: bigfoot\n") {
		t.Fatalf("unexpected parent in generated help: %s", content)
	}
	if strings.Contains(string(content), "parent: step\n") {
		t.Fatal("generated help refers to the Smallstep executable")
	}
}
