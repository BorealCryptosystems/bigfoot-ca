//go:build linux

package localkey

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenRegularDoesNotInheritDescriptor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "encrypted.pem")
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := openRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), uintptr(syscall.F_GETFD), 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	if flags&syscall.FD_CLOEXEC == 0 {
		t.Fatal("local key descriptor can be inherited by a child process")
	}
}
