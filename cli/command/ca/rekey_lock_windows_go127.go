//go:build windows && go1.27

package ca

import "golang.org/x/sys/windows"

// The exclusive handle is released by the kernel when the process exits.
// The lock file remains so an interrupted run cannot leave an orphaned lock.
func lockRekeyPath(path string) (func() error, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	return func() error { return windows.CloseHandle(handle) }, nil
}
