// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/stretchr/testify/require"
)

func TestMTCSharedPostClaimRefusal(t *testing.T) {
	for _, backend := range []struct {
		name   string
		prefix string
	}{
		{name: "postgresql", prefix: "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{name: "mysql", prefix: "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("requires isolated real shared stores")
			}
			runConfiguredMTCServiceCaseWithMirrorHook(t,
				func(t *testing.T, cfg *config.Config) {
					prepareRealMTCSQLConfig(t, cfg, backend.name, backend.prefix)
				}, func(cfg *config.Config) {
					cfg.MTC.TransportTimeout = &provisioner.Duration{Duration: 300 * time.Second}
				}, inspectMTCSharedPostClaim, nil, nil)
		})
	}
}

func expectedMTCSharedClaim(t *testing.T, instance *CA, effects effect.Claimer,
	request [32]byte, template *x509.Certificate, spki []byte,
) effect.Claim {
	t.Helper()
	trust := instance.mtc.options.Runtime.Trust
	expected := *template
	expected.AuthorityKeyId = bytes.Clone(trust.CAID)
	if len(trust.CACertificateDER) != 0 {
		ca, err := x509.ParseCertificate(trust.CACertificateDER)
		require.NoError(t, err)
		if len(ca.SubjectKeyId) != 0 {
			expected.AuthorityKeyId = bytes.Clone(ca.SubjectKeyId)
		}
	}
	entry, payload, err := certificate.BuildEntry(&expected, spki, trust.CAID, trust.LogNumber, 0, trust.Limits)
	require.NoError(t, err)
	claim, err := ledger.AppendEffectClaim(effects.Generation(), request, 0, entry, payload)
	require.NoError(t, err)
	return claim
}

func inspectMTCSharedPostClaim(t *testing.T, instance *CA, startup error,
	_ *config.Config, _ mtcOptions, _ []net.Listener,
) {
	t.Helper()
	require.NoError(t, startup)
	store, ok := instance.auth.GetDatabase().(*authoritydb.DB)
	require.True(t, ok)
	effects, err := store.NewMTCSQLEffectClaimer(authorityRoleTable)
	require.NoError(t, err)
	engine := instance.mtc.runtime.Issuer
	// OpenFencedStores already installs this real worker before CA.Run. A
	// second installation must fail, so these submissions use its branch.
	require.NotNil(t, instance.mtc.runtime.Worker)
	duplicate, err := engine.WithFencedWorker(instance.mtc.runtime.Worker)
	require.ErrorIs(t, err, issuer.ErrInvalid)
	require.Nil(t, duplicate)
	canceled, cancel := context.WithCancel(t.Context())
	defer cancel()
	first, firstSPKI := mtcAppendSubject(t)
	firstRequest := sha256.Sum256([]byte("cancel after successful claim"))
	firstClaim := expectedMTCSharedClaim(t, instance, effects, firstRequest, first, firstSPKI)
	second, secondSPKI := mtcAppendSubject(t)
	secondRequest := sha256.Sum256([]byte("lease lost after successful claim"))
	secondClaim := expectedMTCSharedClaim(t, instance, effects, secondRequest, second, secondSPKI)
	admitted, writes := 0, 0
	faults := &mtcAfterClaimFault{Claimer: effects, after: func(claim effect.Claim) error {
		admitted++
		wire, complete, err := effects.Result(claim)
		require.NoError(t, err, "the real reservation exists before fault injection")
		require.False(t, complete)
		require.Empty(t, wire)
		if claim == firstClaim {
			cancel()
			return nil
		}
		require.Equal(t, secondClaim, claim)
		writes++
		return store.ReleaseSQLAuthorityFence()
	}}
	// Only the fault timing is injected. Claims, journal writes, sessions and
	// the worker remain the real nosql-backed components.
	acmeStore, ok := instance.acmeDB.(*acmeNoSQL.DB)
	require.True(t, ok)
	engine, err = issuer.NewFenced(instance.mtc.runtime.Journal, instance.mtc.runtime.View,
		instance.mtc.options.Runtime.Mirror, instance.mtc.options.Runtime.Trust, faults,
		func(ctx context.Context, request [32]byte) (issuer.CompletionEffectClaimer, error) {
			ref, found, err := instance.mtc.runtime.Journal.ACMEOrderByRequestID(request)
			if err != nil || !found {
				return nil, errors.Join(err, errors.New("MTC ACME order reference is unavailable"))
			}
			return acmeStore.NewMTCCompletionEffectClaimer(ctx, ref, store, effects)
		})
	require.NoError(t, err)
	engine, err = engine.WithFencedWorker(instance.mtc.runtime.Worker)
	require.NoError(t, err)
	before, err := instance.mtc.runtime.Journal.State()
	require.NoError(t, err)
	require.Zero(t, before.Size)
	_, err = engine.SubmitContext(canceled, firstRequest, first, firstSPKI)
	require.ErrorIs(t, err, context.Canceled)
	result, complete, err := effects.Result(firstClaim)
	require.NoError(t, err)
	require.True(t, complete)
	var refused struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(result, &refused))
	require.Equal(t, "not-appended", refused.Status)
	_, err = engine.SubmitContext(t.Context(), firstRequest, first, firstSPKI)
	require.ErrorIs(t, err, authoritydb.ErrMTCSQLEffectConflict)
	require.Equal(t, 1, admitted)
	require.Zero(t, writes)
	_, err = engine.SubmitContext(t.Context(), secondRequest, second, secondSPKI)
	require.ErrorIs(t, err, ledger.ErrUncertain)
	require.False(t, errors.Is(err, ledger.ErrCorrupt))
	require.ErrorContains(t, err, "MTC SQL authority lease is closed")
	result, complete, err = effects.Result(secondClaim)
	require.NoError(t, err)
	require.False(t, complete, "an absent tuple cannot turn uncertainty into not-appended")
	require.Empty(t, result)
	_, err = engine.SubmitContext(t.Context(), secondRequest, second, secondSPKI)
	require.ErrorContains(t, err, "MTC SQL authority lease is closed")
	require.Equal(t, 2, admitted)
	require.Equal(t, 1, writes, "no second call to the uncertain append")
	limit := instance.mtc.options.Runtime.Trust.Limits.MaxCertificateBytes
	for _, request := range [][32]byte{firstRequest, secondRequest} {
		_, _, _, found, err := instance.mtc.runtime.Journal.LookupIssuance(request, limit, limit)
		require.NoError(t, err)
		require.False(t, found)
	}
	after, err := instance.mtc.runtime.Journal.State()
	require.NoError(t, err)
	require.Equal(t, before, after)
}

// mtcAfterClaimFault delegates to the real durable claimer before injecting
// cancellation or loss of the actual owner session. It never invents a result.
type mtcAfterClaimFault struct {
	effect.Claimer
	after func(effect.Claim) error
}

func (f *mtcAfterClaimFault) Claim(claim effect.Claim) error {
	if err := f.Claimer.Claim(claim); err != nil {
		return err
	}
	return f.after(claim)
}
