// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/stretchr/testify/require"
)

type mtcMirrorRestart struct {
	LogPath   string
	StatePath string
	Serve     func(*mirror.Replica) string
}

func stoppedMTCMirrorFixture(t *testing.T, dir string, server *httptest.Server,
	replica *mirror.Replica, start func(*httptest.Server) string,
	roles transport.RoleFingerprints, limits transport.Limits,
) mtcMirrorRestart {
	t.Helper()
	server.Close()
	require.NoError(t, replica.Close())
	return mtcMirrorRestart{
		LogPath:   filepath.Join(dir, "mirror-log.db"),
		StatePath: filepath.Join(dir, "mirror-state.db"),
		Serve: func(replica *mirror.Replica) string {
			handler, err := transport.NewMirrorHandler(replica, roles, limits)
			require.NoError(t, err)
			return start(httptest.NewUnstartedServer(handler))
		},
	}
}
