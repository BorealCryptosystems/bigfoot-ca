package composite

import (
	"os"
	"path/filepath"
	"testing"
)

// Interoperability exports contain only public certificates and CRLs. A
// dedicated run supplies the output directory; ordinary tests write nothing.
func exportExtendedInterop(t *testing.T, profile Profile, mode string,
	objects map[string][]byte,
) {
	t.Helper()
	root := os.Getenv("BIGFOOT_TEST_COMPOSITE_EXTENDED_INTEROP_DIR")
	if root == "" {
		return
	}
	directory := filepath.Join(root, profileName(profile), mode)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, der := range objects {
		if len(der) == 0 || filepath.Base(name) != name {
			t.Fatalf("invalid public fixture name or content: %q", name)
		}
		file, err := os.OpenFile(filepath.Join(directory, name),
			os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(der); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
