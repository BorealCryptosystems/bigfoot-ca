// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/urfave/cli"
)

func helpExportContext(t *testing.T, format, dir string, commands []cli.Command, report bool) *cli.Context {
	t.Helper()
	flags := flag.NewFlagSet("help", flag.ContinueOnError)
	flags.String(format, dir, "")
	flags.Bool("report", false, "")
	if report {
		if err := flags.Set("report", "true"); err != nil {
			t.Fatal(err)
		}
	}
	app := &cli.App{
		Name:     "bigfoot",
		HelpName: "bigfoot",
		Commands: commands,
	}
	return cli.NewContext(app, flags, nil)
}

func runHelpExport(format string, ctx *cli.Context) error {
	if format == "html" {
		return htmlHelpAction(ctx)
	}
	return markdownHelpAction(ctx)
}

func helpIndexName(format string) string {
	if format == "html" {
		return "index.html"
	}
	return "README.mdx"
}

func TestHelpExportKeepsNestedCommandsUnderRoot(t *testing.T) {
	for _, format := range []string{"html", "markdown"} {
		t.Run(format, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "help")
			commands := []cli.Command{{
				Name:     "ca",
				HelpName: "bigfoot ca",
				Subcommands: []cli.Command{{
					Name: "issue",
				}},
			}}
			ctx := helpExportContext(t, format, dir, commands, format == "html")
			if err := runHelpExport(format, ctx); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{
				helpIndexName(format),
				filepath.Join("ca", helpIndexName(format)),
				filepath.Join("ca", "issue", helpIndexName(format)),
			} {
				if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
					t.Errorf("missing generated file %s: %v", name, err)
				}
			}
			if format == "html" {
				for _, name := range []string{"style.css", "report.json"} {
					if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
						t.Errorf("missing generated file %s: %v", name, err)
					}
				}
			}
		})
	}
}

func TestHelpExportRejectsTraversingCommandNames(t *testing.T) {
	for _, format := range []string{"html", "markdown"} {
		for _, tc := range []struct {
			name     string
			commands []cli.Command
		}{
			{name: "top", commands: []cli.Command{{Name: "../escape"}}},
			{name: "nested", commands: []cli.Command{{Name: "ca", Subcommands: []cli.Command{{Name: "../../escape"}}}}},
			{name: "windows separator", commands: []cli.Command{{Name: `..\escape`}}},
			{name: "drive separator", commands: []cli.Command{{Name: `C:\escape`}}},
		} {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				parent := t.TempDir()
				outside := filepath.Join(parent, "escape")
				if err := os.Mkdir(outside, 0755); err != nil {
					t.Fatal(err)
				}
				sentinel := filepath.Join(outside, helpIndexName(format))
				if err := os.WriteFile(sentinel, []byte("untouched"), 0600); err != nil {
					t.Fatal(err)
				}
				ctx := helpExportContext(t, format, filepath.Join(parent, "help"), tc.commands, false)
				if err := runHelpExport(format, ctx); err == nil {
					t.Fatal("expected rejection of traversing command name")
				}
				content, err := os.ReadFile(sentinel)
				if err != nil || string(content) != "untouched" {
					t.Fatalf("file outside export root changed: content=%q, err=%v", content, err)
				}
			})
		}
	}
}

func TestHelpExportRejectsSymlinkOutsideRoot(t *testing.T) {
	for _, format := range []string{"html", "markdown"} {
		t.Run(format, func(t *testing.T) {
			parent := t.TempDir()
			outside := filepath.Join(parent, "outside")
			dir := filepath.Join(parent, "help")
			for _, name := range []string{outside, dir} {
				if err := os.Mkdir(name, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(outside, filepath.Join(dir, "ca")); err != nil {
				t.Skipf("directory symlinks unavailable: %v", err)
			}
			ctx := helpExportContext(t, format, dir, []cli.Command{{Name: "ca"}}, false)
			if err := runHelpExport(format, ctx); err == nil {
				t.Fatal("expected rejection of symlink outside export root")
			}
			if _, err := os.Stat(filepath.Join(outside, helpIndexName(format))); !os.IsNotExist(err) {
				t.Fatalf("unexpected output outside export root: %v", err)
			}
		})
	}
}
