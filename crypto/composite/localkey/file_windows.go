//go:build windows

package localkey

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Set the protected DACL during exclusive creation, before writing any bytes.
func createPrivate(path string) (*os.File, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	return openNative(path, windows.GENERIC_WRITE, windows.CREATE_NEW, sa)
}

func openNative(path string, access, creation uint32, sa *windows.SecurityAttributes) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ, sa, creation,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, errors.Join(ErrFormat, err, windows.CloseHandle(h))
	}
	return os.NewFile(uintptr(h), path), nil
}

func openRegular(path string) (*os.File, error) {
	return openNative(path, windows.GENERIC_READ, windows.OPEN_EXISTING, nil)
}

func syncParentDirectory(string) error {
	return nil
}
