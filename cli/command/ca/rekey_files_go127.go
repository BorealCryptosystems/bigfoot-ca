//go:build go1.27

package ca

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
)

type rekeyOutput struct {
	path    string
	data    []byte
	info    os.FileInfo
	existed bool
}

// writeRekeyFiles validates both outputs before writing either one. Existing
// files are written in place; the certificate and key are not atomic.
func writeRekeyFiles(certPath string, certPEM []byte, keyPath string, keyPEM []byte) error {
	return writeRekeyFilesWithReplace(certPath, certPEM, keyPath, keyPEM, installRekeyOutput)
}

func writeRekeyFilesWithReplace(certPath string, certPEM []byte, keyPath string, keyPEM []byte, replace func(*rekeyOutput) error) (result error) {
	outputs := []*rekeyOutput{{path: certPath, data: certPEM}}
	if keyPath != "" {
		outputs = append(outputs, &rekeyOutput{path: keyPath, data: keyPEM})
	}
	for _, output := range outputs {
		absolute, err := filepath.Abs(output.path)
		if err != nil {
			return err
		}
		output.path = absolute
	}
	if len(outputs) == 2 {
		same := outputs[0].path == outputs[1].path
		if runtime.GOOS == "windows" {
			same = strings.EqualFold(outputs[0].path, outputs[1].path)
		}
		if same {
			return fmt.Errorf("certificate and private key output paths must differ")
		}
	}

	for _, output := range outputs {
		info, err := os.Lstat(output.path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return err
		case info.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("rekey output %s is a symbolic link", output.path)
		case !info.Mode().IsRegular():
			return fileutil.ErrIsDir
		}
		output.existed = true
		output.info = info
		if len(outputs) == 2 && output == outputs[1] {
			first, err := os.Stat(outputs[0].path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err == nil && os.SameFile(first, info) {
				return fmt.Errorf("certificate and private key outputs refer to the same file")
			}
		}
		if !command.IsForce() {
			answer, err := ui.Prompt(fmt.Sprintf("Would you like to overwrite %s [y/n]", output.path), ui.WithValidateYesNo())
			if err != nil {
				return err
			}
			if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
				return fileutil.ErrFileExists
			}
		}
	}
	lockPaths := make([]string, 0, len(outputs))
	for _, output := range outputs {
		lockPaths = append(lockPaths, output.path+".bigfoot-rekey.lock")
	}
	sort.Strings(lockPaths)
	for _, lockPath := range lockPaths {
		unlock, err := lockRekeyPath(lockPath)
		if err != nil {
			return fmt.Errorf("lock rekey output %s: %w", lockPath, err)
		}
		defer func() {
			result = errors.Join(result, unlock())
		}()
	}
	for _, output := range outputs {
		info, err := os.Lstat(output.path)
		if output.existed {
			if err != nil || !os.SameFile(info, output.info) {
				return fmt.Errorf("rekey output %s changed before locking", output.path)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("rekey output %s appeared before locking", output.path)
		}
	}
	for _, output := range outputs {
		if err := replace(output); err != nil {
			return fmt.Errorf("write rekey output %s: %w", output.path, err)
		}
	}
	return nil
}

func writeExistingRekeyOutput(path string, data []byte) (result error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Sync()
}

func installRekeyOutput(output *rekeyOutput) error {
	if output.existed {
		return writeExistingRekeyOutput(output.path, output.data)
	}
	file, err := os.OpenFile(output.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(output.data); err != nil {
		return errors.Join(err, file.Close())
	}
	return errors.Join(file.Sync(), file.Close())
}
