// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// This unit adapter borrows a real journal. The CA integration test separately
// checks the application adapter's durable authority-role binding.
type appendJournalParticipant struct {
	journal *ledger.Journal
	public  MTCIdentity
}

func (p appendJournalParticipant) MTCIdentity() (MTCIdentity, error) {
	id, err := p.journal.Identity()
	if err != nil || id.Domain != p.public.Domain || id.Origin != p.public.Origin {
		return MTCIdentity{}, ErrStore
	}
	return p.public, nil
}

func realAppendParticipant(t *testing.T) (appendJournalParticipant, string) {
	t.Helper()
	key := func() identity.PublicKey {
		private, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(private.Public())
		require.NoError(t, err)
		public, err := identity.ParseSPKI(der)
		require.NoError(t, err)
		return public
	}
	public := MTCIdentity{
		Authority: uuid.New(),
		CAID:      []byte{1},
		MirrorID:  []byte{2},
		LogNumber: 1,
		CA:        key(),
		Mirror:    key(),
	}
	var err error
	public.Origin, err = certificate.LogOrigin(public.CAID, public.LogNumber)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "journal.db")
	journal, err := ledger.Open(path, public.Origin, 16)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, journal.Close()) })
	id, err := journal.Identity()
	require.NoError(t, err)
	public.Domain = id.Domain
	return appendJournalParticipant{
		journal: journal,
		public:  public,
	}, path
}

func TestMTCAppendBlockOrdering(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, appendFirst := range []bool{false, true} {
			name := "block-first"
			if appendFirst {
				name = "append-first"
			}
			t.Run(name, func(t *testing.T) {
				site := initFixture(t, engine)
				s := site.open(t)
				x509Issuer := guardIssuer(t, s, site)
				p, path := realAppendParticipant(t)
				g, err := NewGuardWithMTC([]*Store{s}, []MTCParticipant{p}, 300*time.Second, 16)
				require.NoError(t, err)
				r, _ := plan(t, x509Issuer, 80, name)
				_, err = s.Reserve(r)
				require.NoError(t, err)
				key := incidentKey(t, r.SPKI)
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
				defer cancel()
				require.NoError(t, g.CheckMTCJournal(ctx, p.public.Domain))
				other, err := ledger.Open(path, p.public.Origin, 16)
				require.Error(t, err, "second journal owner must be refused")
				require.Nil(t, other)
				appendEntry := func() error {
					_, err := p.journal.AppendIssuance(digest("MTC request"), func(index uint64) ([]byte, []byte, error) {
						return certificate.BuildEntry(&x509.Certificate{
							Subject:   pkix.Name{CommonName: "leaf.example"},
							DNSNames:  []string{"leaf.example"},
							KeyUsage:  x509.KeyUsageDigitalSignature,
							NotBefore: clock().Add(-time.Minute),
							NotAfter:  clock().Add(time.Minute),
						}, r.SPKI, p.public.CAID, p.public.LogNumber, index, certificate.DefaultLimits())
					})
					return err
				}
				if appendFirst {
					entered, release := make(chan struct{}), make(chan struct{})
					written, blocked := make(chan error, 1), make(chan error, 1)
					go func() {
						written <- g.WithMTCAppend(ctx, p.public.Domain, key, func() error {
							close(entered)
							select {
							case <-release:
								return appendEntry()
							case <-ctx.Done():
								return ctx.Err()
							}
						})
					}()
					select {
					case <-entered:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					go func() { blocked <- blockTestSubject(s, r.SPKI, incidentDecision(s, key)) }()
					awaitGuardQueue(t, ctx, g, 1)
					require.ErrorIs(t, s.Close(), ErrBusy)
					select {
					case err := <-blocked:
						t.Fatalf("block passed the admitted append: %v", err)
					default:
					}
					close(release)
					require.NoError(t, <-written)
					require.NoError(t, <-blocked)
				} else {
					require.NoError(t, blockTestSubject(s, r.SPKI, incidentDecision(s, key)))
				}
				before, err := p.journal.State()
				require.NoError(t, err)
				want := uint64(0)
				if appendFirst {
					want = 1
				}
				require.Equal(t, want, before.Size)
				require.ErrorIs(t, g.WithMTCAppend(ctx, p.public.Domain, key, appendEntry), ErrConflict)
				after, err := p.journal.State()
				require.NoError(t, err)
				require.Equal(t, before, after)
				if appendFirst {
					index, payload, err := p.journal.IssuancePayload(digest("MTC request"))
					require.NoError(t, err)
					require.Zero(t, index)
					entry, err := certificate.EntryFromTBS(payload, nil)
					require.NoError(t, err)
					stored, err := p.journal.Entry(index)
					require.NoError(t, err)
					require.Equal(t, entry, stored)
				}
			})
		}
	})
}
