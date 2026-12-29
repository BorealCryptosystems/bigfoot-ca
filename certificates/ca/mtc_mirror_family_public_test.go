// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func TestMTCMirrorFamilyPublicService(t *testing.T) {
	cfg, roots, _, identity := mtcLabFixture(t)
	cfg.Role = "mirror"
	cfg.LastLogNumber = 2
	cfg.MaxEntries = 1
	cfg.MaxBatch = 1
	// Both ports are allocated by the OS, with distinct configuration strings.
	cfg.Address = "127.0.0.1:00"
	cfg.Public = &mtcMirrorPublicConfig{
		PrefixURL:         "https://mirror.example.test/c2sp",
		Address:           "127.0.0.1:0",
		ServerCert:        cfg.ServerCert,
		ServerKey:         cfg.ServerKey,
		MaxResponseBytes:  65535,
		MaxConcurrent:     2,
		MaxCheckpointAge:  "1h",
		PromotionInterval: "30s",
		ReadHeaderTime:    "300s",
		ReadTime:          "300s",
		WriteTime:         "300s",
		IdleTime:          "300s",
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	cfg.CAPublic = key.Public().(*mldsa.PublicKey).Bytes()
	name, err := certificate.Name(cfg.CAID)
	require.NoError(t, err)
	ca, err := cosign.NewSigner(name, key)
	require.NoError(t, err)
	mirrorPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MirrorPublic)
	require.NoError(t, err)
	wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("served")})
	require.NoError(t, err)
	root := merkle.LeafHash(wire)
	for round := 0; round < 2; round++ {
		service, err := openMTCLabService(cfg, []byte("password"))
		require.NoError(t, err)
		func() {
			privateDone, publicDone := make(chan error, 1), make(chan error, 1)
			go func() {
				privateDone <- service.server.Serve(tls.NewListener(service.listener, service.server.TLSConfig))
			}()
			go func() {
				publicDone <- service.publicServer.Serve(tls.NewListener(service.publicListener, service.publicServer.TLSConfig))
			}()
			defer func() {
				require.NoError(t, service.server.Close())
				require.NoError(t, service.publicServer.Close())
				require.ErrorIs(t, <-privateDone, http.ErrServerClosed)
				require.ErrorIs(t, <-publicDone, http.ErrServerClosed)
				require.NoError(t, service.closeStore())
			}()
			if round == 0 {
				rpc, err := transport.NewClient("https://"+service.listener.Addr().String(),
					&tls.Config{RootCAs: roots, Certificates: []tls.Certificate{identity}},
					transport.ClientOptions{Timeout: 300 * time.Second, MaxRequestBytes: 65535, MaxResponseBytes: 65535})
				require.NoError(t, err)
				for number := uint16(1); number <= 2; number++ {
					origin, err := certificate.LogOrigin(cfg.CAID, number)
					require.NoError(t, err)
					client := transport.MirrorClient{RPC: rpc, Origin: origin, LogNumber: number, PublicKey: mirrorPublic}
					candidate := checkpoint.Candidate{
						State:        checkpoint.State{Origin: origin, Size: 1, Root: root},
						PreviousRoot: merkle.EmptyHash(),
					}
					sig, err := ca.Sign(origin, 42, 0, 1, root)
					require.NoError(t, err)
					_, err = client.Apply(context.Background(), candidate,
						[]ledger.Record{{RequestID: [32]byte{byte(number)}, Wire: wire}}, nil, sig)
					require.NoError(t, err)
				}
				require.NoError(t, service.publicDistribution.Promote(context.Background()))
			}
			httpTransport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
			defer httpTransport.CloseIdleConnections()
			client := &http.Client{Transport: httpTransport, Timeout: 300 * time.Second}
			for number := uint16(1); number <= 2; number++ {
				origin, err := certificate.LogOrigin(cfg.CAID, number)
				require.NoError(t, err)
				url := fmt.Sprintf("https://%s/c2sp/%x/tile/0/000.p/1", service.publicListener.Addr(), sha256.Sum256([]byte(origin)))
				response, err := client.Get(url)
				require.NoError(t, err)
				body, err := io.ReadAll(io.LimitReader(response.Body, 65536))
				require.NoError(t, response.Body.Close())
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, response.StatusCode)
				require.Equal(t, root[:], body)
			}
		}()
	}
}
