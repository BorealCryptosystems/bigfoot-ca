// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"github.com/smallstep/nosql/database"
	"os"
)

func OpenLocalKeyspace(string, string, LocalKeyspaceOptions) (database.AtomicStore, error) {
	return nil, database.ErrOpNotSupported
}
func InspectLocalStore(string, string, string) (os.FileInfo, error) {
	return nil, database.ErrOpNotSupported
}
func InspectIdleLocalFiles(string) ([]LocalFileDigest, error) { return nil, database.ErrOpNotSupported }
func CopyIdleLocalFiles(string, string, LocalCopyProtection) ([]LocalFileDigest, error) {
	return nil, database.ErrOpNotSupported
}
