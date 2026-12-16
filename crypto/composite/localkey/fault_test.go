package localkey

import (
	"errors"
	"io"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

type failingFile struct {
	writeErr error
	syncErr  error
	closeErr error
	closed   bool
	wrote    int
}

func (file *failingFile) Write(data []byte) (int, error) {
	if file.writeErr != nil {
		return 0, file.writeErr
	}
	file.wrote = len(data)
	return len(data), nil
}

func (file *failingFile) Sync() error {
	return file.syncErr
}

func (file *failingFile) Close() error {
	file.closed = true
	return file.closeErr
}

func TestCreateReportsFileFailuresWithoutPublishingSPKI(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	failure := errors.New("injected filesystem failure")
	for _, scenario := range []struct {
		name      string
		writeErr  error
		syncErr   error
		closeErr  error
		parentErr error
	}{
		{name: "write", writeErr: failure},
		{name: "sync", syncErr: failure},
		{name: "close", closeErr: failure},
		{name: "parent", parentErr: failure},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			file := &failingFile{
				writeErr: scenario.writeErr,
				syncErr:  scenario.syncErr,
				closeErr: scenario.closeErr,
			}
			files := fileOperations{
				create:  func(string) (writeSyncCloser, error) { return file, nil },
				syncDir: func(string) error { return scenario.parentErr },
			}
			spki, err := createEncrypted("new.pem", composite.MLDSA44Ed25519, testPassword(t), files)
			if !errors.Is(err, failure) || spki != nil || !file.closed {
				t.Fatalf("got SPKI=%v, err=%v, closed=%v", spki, err, file.closed)
			}
			if scenario.writeErr == nil && file.wrote == 0 {
				t.Fatal("failure reached before the encrypted write")
			}
		})
	}
}

func TestCreateReportsShortWrite(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	file := &shortWriteFile{}
	files := fileOperations{
		create:  func(string) (writeSyncCloser, error) { return file, nil },
		syncDir: func(string) error { return nil },
	}
	spki, err := createEncrypted("new.pem", composite.MLDSA44Ed25519, testPassword(t), files)
	if spki != nil || !errors.Is(err, io.ErrShortWrite) || !file.closed {
		t.Fatalf("got SPKI=%v, err=%v, closed=%v", spki, err, file.closed)
	}
}

type shortWriteFile struct {
	closed bool
}

func (*shortWriteFile) Write(data []byte) (int, error) { return len(data) - 1, nil }
func (*shortWriteFile) Sync() error                    { return nil }
func (file *shortWriteFile) Close() error {
	file.closed = true
	return nil
}
