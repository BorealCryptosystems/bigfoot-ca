// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyRuntimeRealPeers(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			const last = uint16(11)
			x := newMTCFamilyRuntimeRange(t, driver, 1, last)
			ext, err := ldp.BuildExtension(x.cfg.MTC.LDP.ExperimentalOID, []string{"https://ldp.example.test/11/ldp"}, 1, 512)
			require.NoError(t, err)
			x.cfg.MTC.LDP.MaxExtensionBytes = len(ext.Value)
			ctx := t.Context()
			public, _, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			spki, err := x509.MarshalPKIXPublicKey(public)
			require.NoError(t, err)
			now := time.Now().UTC().Truncate(time.Second)
			template := &x509.Certificate{
				NotBefore:   now.Add(-time.Minute),
				NotAfter:    now.Add(time.Hour),
				DNSNames:    []string{"example.test"},
				KeyUsage:    x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			var firstOrigin string
			var firstDER []byte
			for number := uint16(1); number < last; number++ {
				beforeGuard, beforeMirror := x.guardCalls.Load(), x.mirrorCalls.Load()
				selected, options, err := x.selector.current(ctx)
				require.NoError(t, err)
				require.Equal(t, beforeGuard, x.guardCalls.Load(), "selection made a remote call")
				require.Equal(t, beforeMirror, x.mirrorCalls.Load())
				require.Equal(t, number, options.Runtime.Trust.LogNumber)
				require.Equal(t, number, options.Runtime.Guard.(transport.GuardClient).LogNumber)
				require.Equal(t, number, options.Runtime.Mirror.(transport.MirrorClient).LogNumber)
				require.Same(t, x.options.Runtime.Guard.(transport.GuardClient).RPC, options.Runtime.Guard.(transport.GuardClient).RPC)
				require.Same(t, x.options.Runtime.Mirror.(transport.MirrorClient).RPC, options.Runtime.Mirror.(transport.MirrorClient).RPC)
				request := [32]byte{byte(number)}
				_, err = selected.Issuer.SubmitContext(ctx, request, template, spki)
				require.NoError(t, err)
				_, err = selected.Worker.Step(ctx)
				require.NoError(t, err)
				der, err := selected.Issuer.Complete(ctx, request, now)
				require.NoError(t, err)
				trust := options.Runtime.Trust
				trust.Now = now
				trust.Purpose = x509.ExtKeyUsageServerAuth
				trust.DNSName = "example.test"
				cert, err := certificate.VerifyStandalone(der, trust)
				require.NoError(t, err)
				require.Equal(t, uint64(number)<<48, cert.SerialNumber.Uint64())
				uris, err := ldp.ParseExtension(cert, x.cfg.MTC.LDP.ExperimentalOID, 1, 512)
				require.NoError(t, err)
				require.Equal(t, []string{fmt.Sprintf("https://ldp.example.test/%d/ldp", number)}, uris)
				if number == 1 {
					firstOrigin, firstDER = selected.Issuer.Origin(), der
				}
				next, err := x.selector.family.Rotate(ctx, number, x.views,
					trust.CAPublic, trust.MirrorID, trust.MirrorPublic)
				require.NoError(t, err)
				require.Equal(t, number+1, next)
				_, err = selected.Issuer.SubmitContext(ctx, [32]byte{255}, template, spki)
				require.ErrorIs(t, err, ledger.ErrClosedJournal)
				require.NoError(t, selected.Close())
			}
			x.stopGuard()
			x.stopMirror()
			// Storage fixture for an already changed current mirror role.
			// This exercises historical selection, not ChangeMTCMirror itself.
			// Original closure notes and public keys are deliberately untouched.
			oldMirror := x.options.Runtime.Trust.MirrorPublic.Bytes()
			newKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
			require.NoError(t, err)
			x.cfg.MTC.MirrorID = []byte{9}
			x.cfg.MTC.MirrorPublic = newKey.Public().(*mldsa.PublicKey).Bytes()
			x.options.Runtime.Trust.MirrorID = x.cfg.MTC.MirrorID
			x.options.Runtime.Trust.MirrorPublic = newKey.Public().(*mldsa.PublicKey)
			raw, err := x.owner.Get(authorityRoleTable, authorityRoleKey)
			require.NoError(t, err)
			var role authorityRoleRecord
			require.NoError(t, json.Unmarshal(raw, &role))
			role.MirrorID = x.cfg.MTC.MirrorID
			digest := sha256.Sum256(x.cfg.MTC.MirrorPublic)
			role.MirrorPublicHash = digest[:]
			raw, err = json.Marshal(role)
			require.NoError(t, err)
			require.NoError(t, x.owner.Set(authorityRoleTable, authorityRoleKey, raw))
			x.reopen(t)
			beforeGuard, beforeMirror := x.guardCalls.Load(), x.mirrorCalls.Load()
			historical, options, err := x.selector.forOrigin(ctx, firstOrigin)
			require.NoError(t, err)
			require.Equal(t, uint16(1), options.Runtime.Trust.LogNumber)
			require.Equal(t, oldMirror, options.Runtime.Trust.MirrorPublic.Bytes())
			require.NotEqual(t, x.cfg.MTC.MirrorPublic, options.Runtime.Trust.MirrorPublic.Bytes())
			der, err := historical.Issuer.Complete(ctx, [32]byte{1}, now)
			require.NoError(t, err)
			require.Equal(t, firstDER, der)
			require.NoError(t, historical.Close())
			require.Equal(t, beforeGuard, x.guardCalls.Load())
			require.Equal(t, beforeMirror, x.mirrorCalls.Load())
			_, current, err := x.selector.family.Current(ctx)
			require.NoError(t, err)
			require.Equal(t, last, current)
		})
	}
}

func TestMTCFamilyRuntimeSelectionRefusals(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			ctx := t.Context()
			origin, err := certificate.LogOrigin(x.cfg.MTC.CAID, 1)
			require.NoError(t, err)
			for _, bad := range []string{"", origin + "0", origin + "/", origin[:len(origin)-1] + "01", origin[:len(origin)-1] + "2", "oid/9.0.1"} {
				_, _, err := x.selector.forOrigin(ctx, bad)
				require.Error(t, err)
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			_, _, err = x.selector.forOrigin(canceled, origin)
			require.ErrorIs(t, err, context.Canceled)
			_, _, err = x.selector.current(canceled)
			require.ErrorIs(t, err, context.Canceled)
			_, _, err = x.selector.forNumber(nil, 1)
			require.Error(t, err)
			for _, mutate := range []func(*mtcOptions){
				func(o *mtcOptions) { o.ProvisionerID = "" },
				func(o *mtcOptions) { o.ProvisionerID = "other" },
				func(o *mtcOptions) { o.Runtime.MaxEntries++ },
				func(o *mtcOptions) { o.Runtime.Guard = nil },
				func(o *mtcOptions) { o.Runtime.Mirror = nil },
				func(o *mtcOptions) { o.Runtime.Trust.LogNumber = 2 },
			} {
				bad := x.options
				mutate(&bad)
				_, err := prepareMTCFamilyRuntime(ctx, x.owner, x.views, x.cfg, bad)
				require.Error(t, err)
			}
			otherConfig := *x.cfg
			otherMTC := *x.cfg.MTC
			otherMTC.ProvisionerID = "other"
			otherConfig.MTC = &otherMTC
			otherOptions := x.options
			otherOptions.ProvisionerID = "other"
			_, err = prepareMTCFamilyRuntime(ctx, x.owner, x.views, &otherConfig, otherOptions)
			require.Error(t, err, "configuration and options must match the durable provisioner")
			role, err := x.owner.Get(authorityRoleTable, authorityRoleKey)
			require.NoError(t, err)
			require.NoError(t, x.owner.Set(authorityRoleTable, authorityRoleKey, []byte("changed")))
			_, _, err = x.selector.current(ctx)
			require.Error(t, err)
			require.NoError(t, x.owner.Set(authorityRoleTable, authorityRoleKey, role))
			selected, options, err := x.selector.current(ctx)
			require.NoError(t, err)
			options.Runtime.Trust.CAID[0] ^= 1
			options.Runtime.Trust.MirrorID[0] ^= 1
			require.NoError(t, selected.Close())
			again, options, err := x.selector.current(ctx)
			require.NoError(t, err)
			require.Equal(t, x.cfg.MTC.CAID, options.Runtime.Trust.CAID)
			require.Equal(t, x.cfg.MTC.MirrorID, options.Runtime.Trust.MirrorID)
			require.NoError(t, again.Close())
			wrong, err := mldsa.GenerateKey(mldsa.MLDSA44())
			require.NoError(t, err)
			bad := x.options
			bad.Runtime.Trust.CAPublic = wrong.Public().(*mldsa.PublicKey)
			_, err = prepareMTCFamilyRuntime(ctx, x.owner, x.views, x.cfg, bad)
			require.Error(t, err)
			require.Zero(t, x.guardCalls.Load())
			require.Zero(t, x.mirrorCalls.Load())
		})
	}
}
