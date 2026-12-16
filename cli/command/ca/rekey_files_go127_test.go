//go:build go1.27

package ca

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
)

func TestWriteRekeyFiles(t *testing.T) {
	ctxFlags := flag.NewFlagSet("rekey-output-test", flag.ContinueOnError)
	ctxFlags.Bool("force", true, "")
	ctx := cli.NewContext(&cli.App{}, ctxFlags, nil)
	if err := command.ActionFunc(func(*cli.Context) error { return nil })(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		flags := flag.NewFlagSet("rekey-output-reset", flag.ContinueOnError)
		flags.Bool("force", false, "")
		_ = command.ActionFunc(func(*cli.Context) error { return nil })(cli.NewContext(&cli.App{}, flags, nil))
	})

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	for _, output := range []struct {
		path string
		data []byte
	}{{certPath, []byte("old certificate")}, {keyPath, []byte("old key")}} {
		if err := os.WriteFile(output.path, output.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	modeSupported := runtime.GOOS != "windows"
	if modeSupported {
		if err := os.Chmod(certPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(keyPath, 0o640); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		modeSupported = info.Mode().Perm() == 0o640
		if !modeSupported {
			t.Log("filesystem does not represent Unix mode bits; content and rollback checks continue")
		}
	}
	if err := writeRekeyFiles(certPath, []byte("new certificate"), keyPath, []byte("new key")); err != nil {
		t.Fatal(err)
	}
	assertRekeyFile(t, certPath, []byte("new certificate"))
	assertRekeyFile(t, keyPath, []byte("new key"))
	if modeSupported {
		for _, output := range []struct {
			path string
			mode os.FileMode
		}{{certPath, 0o644}, {keyPath, 0o640}} {
			info, err := os.Stat(output.path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != output.mode {
				t.Fatalf("existing file mode changed: %s mode=%v", output.path, info.Mode().Perm())
			}
		}
	}
	var replacements int
	injectedFailure := func(output *rekeyOutput) error {
		replacements++
		if replacements == 2 {
			return errors.New("injected second output replacement failure")
		}
		return installRekeyOutput(output)
	}
	if err := writeRekeyFilesWithReplace(certPath, []byte("bad certificate"), keyPath, []byte("bad key"), injectedFailure); err == nil || replacements != 2 {
		t.Fatalf("replacement failure was not reported: error=%v replacements=%d", err, replacements)
	}
	assertRekeyFile(t, certPath, []byte("bad certificate"))
	assertRekeyFile(t, keyPath, []byte("new key"))
	partialFailure := func(output *rekeyOutput) error {
		if output.path == keyPath {
			if err := writeExistingRekeyOutput(output.path, []byte("partial")); err != nil {
				return err
			}
			return errors.New("injected partial write failure")
		}
		return installRekeyOutput(output)
	}
	if err := writeRekeyFilesWithReplace(certPath, []byte("bad certificate"), keyPath, []byte("bad key"), partialFailure); err == nil {
		t.Fatal("partial write failure was not reported")
	}
	assertRekeyFile(t, certPath, []byte("bad certificate"))
	assertRekeyFile(t, keyPath, []byte("partial"))
	if err := writeRekeyFiles(certPath, []byte("new certificate"), keyPath, []byte("new key")); err != nil {
		t.Fatal(err)
	}

	if err := writeRekeyFiles(certPath, []byte("bad certificate"), filepath.Join(dir, "missing", "key.pem"), []byte("bad key")); err == nil {
		t.Fatal("invalid key output accepted")
	}
	assertRekeyFile(t, certPath, []byte("new certificate"))
	assertRekeyFile(t, keyPath, []byte("new key"))
	if err := writeRekeyFiles(certPath, []byte("bad certificate"), certPath, []byte("bad key")); err == nil {
		t.Fatal("identical output paths accepted")
	}
	assertRekeyFile(t, certPath, []byte("new certificate"))

	lockPath := certPath + ".bigfoot-rekey.lock"
	unlock, err := lockRekeyPath(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRekeyFiles(certPath, []byte("bad certificate"), keyPath, []byte("bad key")); err == nil {
		t.Fatal("concurrent rekey lock ignored")
	}
	assertRekeyFile(t, certPath, []byte("new certificate"))
	assertRekeyFile(t, keyPath, []byte("new key"))
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	if err := writeRekeyFiles(certPath, []byte("later certificate"), keyPath, []byte("later key")); err != nil {
		t.Fatalf("a lock file left after process exit blocked rekey: %v", err)
	}
	assertRekeyFile(t, certPath, []byte("later certificate"))
	assertRekeyFile(t, keyPath, []byte("later key"))
	if matches, err := filepath.Glob(filepath.Join(dir, ".bigfoot-rekey-*")); err != nil || len(matches) != 0 {
		t.Fatalf("temporary rekey files remain: %v, %v", matches, err)
	}
}

func assertRekeyFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s contains %q; want %q", path, got, want)
	}
}
