//go:build windows

package localkey

import "os"

func openRegular(path string) (*os.File, error) {
	return os.Open(path)
}

func syncParentDirectory(string) error {
	return nil
}
