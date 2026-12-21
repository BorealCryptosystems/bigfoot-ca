package tls

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

const provenanceHeader = "file\tsource\trevision\tsource_path\tsource_sha256\tcurrent_sha256\tlicense"

func TestProvenanceManifest(t *testing.T) {
	if err := verifyProvenanceManifest(".", "PROVENANCE.tsv"); err != nil {
		t.Fatal(err)
	}
}

func TestProvenanceManifestRejectsDrift(t *testing.T) {
	root := t.TempDir()
	source := []byte("package fixture\n")
	if err := os.WriteFile(filepath.Join(root, "fixture.go"), source, 0600); err != nil {
		t.Fatal(err)
	}
	hash := fmt.Sprintf("%X", sha256.Sum256(source))
	row := fmt.Sprintf("fixture.go\tBorealCryptosystems\t2026-12-21\tnew\t-\t%s\tBSD-3-Clause\n", hash)
	manifest := filepath.Join(root, "PROVENANCE.tsv")
	writeManifest := func(body string) {
		t.Helper()
		if err := os.WriteFile(manifest, []byte(provenanceHeader+"\n"+body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeManifest(row)
	if err := verifyProvenanceManifest(root, manifest); err != nil {
		t.Fatalf("valid manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "fixture.go"), []byte("package changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyProvenanceManifest(root, manifest); err == nil {
		t.Fatal("modified source accepted")
	}
	if err := os.WriteFile(filepath.Join(root, "fixture.go"), source, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "unlisted.go"), source, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyProvenanceManifest(root, manifest); err == nil {
		t.Fatal("unlisted source accepted")
	}
	if err := os.Remove(filepath.Join(root, "unlisted.go")); err != nil {
		t.Fatal(err)
	}
	writeManifest(strings.Replace(row, "fixture.go", "../fixture.go", 1))
	if err := verifyProvenanceManifest(root, manifest); err == nil {
		t.Fatal("path traversal accepted")
	}
}

func verifyProvenanceManifest(root, manifest string) error {
	input, err := os.Open(manifest)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(input, 1<<20+1))
	closeErr := input.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if len(data) > 1<<20 {
		return fmt.Errorf("provenance manifest exceeds 1 MiB")
	}
	reader := csv.NewReader(strings.NewReader(string(data)))
	reader.Comma = '\t'
	reader.FieldsPerRecord = 7
	rows, err := reader.ReadAll()
	if err != nil {
		return err
	}
	if len(rows) < 2 || strings.Join(rows[0], "\t") != provenanceHeader {
		return fmt.Errorf("invalid provenance header")
	}
	listed := make(map[string]bool, len(rows)-1)
	for _, row := range rows[1:] {
		name := row[0]
		if name == "" || path.Clean(name) != name ||
			strings.HasPrefix(name, "../") || strings.HasPrefix(name, "/") ||
			strings.ContainsAny(name, ":\\") || path.Ext(name) != ".go" {
			return fmt.Errorf("invalid provenance path %q", name)
		}
		if listed[name] {
			return fmt.Errorf("duplicate provenance path %q", name)
		}
		listed[name] = true
		if row[1] == "" || row[2] == "" || row[3] == "" || row[6] == "" {
			return fmt.Errorf("incomplete provenance for %q", name)
		}
		switch row[1] {
		case "BorealCryptosystems":
			if row[3] != "new" || row[4] != "-" {
				return fmt.Errorf("invalid local source attribution for %q", name)
			}
		case "golang.org/go", "refraction-networking/utls":
			if !validSHA256(row[4]) || path.Clean(row[3]) != row[3] ||
				strings.ContainsAny(row[3], ":\\") ||
				strings.HasPrefix(row[3], "../") || strings.HasPrefix(row[3], "/") {
				return fmt.Errorf("invalid upstream source attribution for %q", name)
			}
		default:
			return fmt.Errorf("unknown source for %q", name)
		}
		if !validSHA256(row[5]) {
			return fmt.Errorf("invalid current hash for %q", name)
		}
		file := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(file)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("provenance path is not a regular file: %q", name)
		}
		if info.Size() > 8<<20 {
			return fmt.Errorf("provenance source exceeds 8 MiB: %q", name)
		}
		current, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if got := fmt.Sprintf("%X", sha256.Sum256(current)); got != row[5] {
			return fmt.Errorf("current source hash mismatch for %q", name)
		}
	}
	return filepath.WalkDir(root, func(file string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || path.Ext(entry.Name()) != ".go" {
			return nil
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		if !listed[filepath.ToSlash(rel)] {
			return fmt.Errorf("unlisted Go source %q", filepath.ToSlash(rel))
		}
		return nil
	})
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToUpper(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}
