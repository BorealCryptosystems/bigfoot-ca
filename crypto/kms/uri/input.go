//go:build !wasm

package uri

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/termutil"
)

// readPIN defines the method used to read a pin, it can be changed for testing
// purposes.
var readPIN = termutil.ReadPassword

func readFile(path string) ([]byte, error) {
	u, err := url.Parse(path)
	if err == nil && (u.Scheme == "" || u.Scheme == "file") {
		if runtime.GOOS == "windows" && u.Scheme == "file" && u.Host != "" {
			return nil, errors.New("file URI must not contain a host")
		}
		switch {
		case u.Path != "":
			path = u.Path
			if u.Scheme == "file" && runtime.GOOS == "windows" && len(path) >= 3 &&
				path[0] == '/' && ((path[1] >= 'A' && path[1] <= 'Z') ||
				(path[1] >= 'a' && path[1] <= 'z')) && path[2] == ':' {
				path = path[1:]
			}
			path = filepath.FromSlash(path)
		case u.Opaque != "":
			path = u.Opaque
			path = filepath.FromSlash(path)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrapf(err, "error reading %s", path)
	}
	return b, nil
}
