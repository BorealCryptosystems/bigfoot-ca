//go:build go1.27

package ca

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
)

func TestDirectRekeyAvoidsSecretTempFiles(t *testing.T) {
	flags := flag.NewFlagSet("rekey-direct-test", flag.ContinueOnError)
	flags.Bool("force", true, "")
	if err := command.ActionFunc(func(*cli.Context) error { return nil })(cli.NewContext(&cli.App{}, flags, nil)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reset := flag.NewFlagSet("rekey-direct-reset", flag.ContinueOnError)
		reset.Bool("force", false, "")
		_ = command.ActionFunc(func(*cli.Context) error { return nil })(cli.NewContext(&cli.App{}, reset, nil))
	})

	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	for _, path := range []string{cert, key} {
		if err := os.WriteFile(path, []byte("old data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inspect := func(output *rekeyOutput) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".bigfoot-rekey-") {
				return errors.New("rekey created a temporary file")
			}
		}
		return installRekeyOutput(output)
	}
	if err := writeRekeyFilesWithReplace(cert, []byte("new certificate"), key, []byte("new key"), inspect); err != nil {
		t.Fatal(err)
	}
	assertRekeyFile(t, cert, []byte("new certificate"))
	assertRekeyFile(t, key, []byte("new key"))

	newCert := filepath.Join(dir, "new-cert.pem")
	newKey := filepath.Join(dir, "new-key.pem")
	if err := writeRekeyFilesWithReplace(newCert, []byte("second certificate"), newKey, []byte("second key"), inspect); err != nil {
		t.Fatal(err)
	}
	assertRekeyFile(t, newCert, []byte("second certificate"))
	assertRekeyFile(t, newKey, []byte("second key"))

	hardlink := filepath.Join(dir, "hardlink.pem")
	if err := os.Link(cert, hardlink); err != nil {
		t.Fatal(err)
	}
	if err := writeRekeyFiles(cert, []byte("bad certificate"), hardlink, []byte("bad key")); err == nil ||
		!strings.Contains(err.Error(), "refer to the same file") {
		t.Fatalf("hardlinked outputs were not refused by SameFile: %v", err)
	}
	assertRekeyFile(t, cert, []byte("new certificate"))
	assertRekeyFile(t, hardlink, []byte("new certificate"))

	if runtime.GOOS != "windows" {
		modeProbe := filepath.Join(dir, "mode-probe")
		if err := os.WriteFile(modeProbe, []byte("probe"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(modeProbe, 0o640); err != nil {
			t.Fatal(err)
		}
		probeInfo, err := os.Stat(modeProbe)
		if err != nil {
			t.Fatal(err)
		}
		if probeInfo.Mode().Perm() == 0o640 {
			for _, path := range []string{newCert, newKey} {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o600 {
					t.Fatalf("new output %s has mode %v", path, info.Mode().Perm())
				}
			}
		} else {
			t.Log("filesystem does not represent Unix mode bits; content checks continue")
		}
	}
}
