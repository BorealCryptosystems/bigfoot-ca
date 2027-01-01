// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// GenerationPublicClient acquires proof material from the CA and mirror
// prefixes and exact CRL URL in the current generation. TLS roots are pinned
// separately from PKIX certificate roots. No client identity, redirect,
// proxy, retry, policy installation or incomplete-state repair is performed.
type GenerationPublicClient struct {
	State     *truststate.GenerationStore
	LogNumber uint16
	Timeout   time.Duration
	Limits    GenerationDistributionLimits
}

type publicGenerationRead struct {
	reader   DistributionClient
	view     *truststate.GenerationVerifier
	snapshot truststate.GenerationSnapshot
	clients  []*Client
}

func (read *publicGenerationRead) close() {
	for _, client := range read.clients {
		client.http.CloseIdleConnections()
	}
}

// OpenTrust fetches, validates and anchors the current CRL before returning
// a generation-bound verifier. It needs no landmark or checkpoint for normal
// standalone verification. The caller owns the store for the handle's lifetime.
func (client GenerationPublicClient) OpenTrust(ctx context.Context) (*truststate.GenerationVerifier, error) {
	if ctx == nil || client.Timeout <= 0 {
		return nil, errInput
	}
	ctx, cancel := context.WithTimeout(ctx, client.Timeout)
	defer cancel()
	prepared, err := client.prepare(ctx)
	if err != nil {
		return nil, err
	}
	defer prepared.close()
	return prepared.view, nil
}

// FetchTrustedSubtree compares the independently authenticated CA and mirror
// checkpoints, checks entry bundles and Merkle tiles, then verifies the full
// configured quorum and consistency with retained heads. Only the validated
// head and CRL floor are persisted; subtree roots remain ephemeral.
func (client GenerationPublicClient) FetchTrustedSubtree(ctx context.Context, index uint64) (*truststate.GenerationLiveSubtree, error) {
	return client.fetchObserved(ctx, index, (*truststate.GenerationVerifier).DistributionObservation)
}

func (client GenerationPublicClient) fetchObserved(ctx context.Context, index uint64, observe observeDistribution) (*truststate.GenerationLiveSubtree, error) {
	if index >= merkle.MaxTreeSize {
		return nil, errInput
	}
	if ctx == nil || client.Timeout <= 0 {
		return nil, errInput
	}
	ctx, cancel := context.WithTimeout(ctx, client.Timeout)
	defer cancel()
	prepared, err := client.prepare(ctx)
	if err != nil {
		return nil, err
	}
	defer prepared.close()
	reader := prepared.reader
	caPath := "/" + strconv.FormatUint(uint64(client.LogNumber), 10)
	note, err := reader.read(ctx, caPath+"/checkpoint", client.Limits.MaxCheckpointBytes, "text/plain; charset=utf-8")
	if err != nil {
		return nil, err
	}
	seen := observe(prepared.view)
	continuity := prepared.snapshot.Document.Continuity
	limits := client.Limits
	limits.restrict(continuity)
	var evidence truststate.GenerationLogEvidence
	var caErr error
	if continuity != nil {
		// The CA note stands on its own even when the mirror is down.
		evidence, caErr = observeNote(ctx, reader, prepared.view, note, limits, seen, "c2sp-public", true, seen.ObservedAt())
		if caErr != nil && !errors.Is(caErr, ErrRemote) {
			return nil, caErr
		}
	}
	mirrorReader := reader
	mirrorReader.RPC = reader.MirrorRPC
	mirrorNote, err := mirrorReader.read(ctx, reader.MirrorLogPath+"/checkpoint", client.Limits.MaxCheckpointBytes, "text/plain; charset=utf-8")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(note, mirrorNote) {
		if continuity == nil {
			return nil, ErrRemote
		}
		_, mirrorErr := observeNote(ctx, reader, prepared.view, mirrorNote, limits, seen, "c2sp-public", true, time.Now().UTC())
		return nil, mismatchedNotes(ctx, caErr, mirrorErr)
	}
	if continuity == nil {
		evidence, caErr = readCheckpointVotesAt(ctx, reader, prepared.view, note, limits, time.Now().UTC())
	}
	if caErr != nil {
		return nil, caErr
	}
	return fetchGenerationSubtree(ctx, reader, prepared.view, prepared.snapshot, evidence, index, limits, seen)
}

// Distinct notes preclude delivery even when the disagreement is unsigned.
func mismatchedNotes(ctx context.Context, errA, errB error) error {
	if errA != nil && !errors.Is(errA, ErrRemote) {
		return errA
	}
	if errB != nil && !errors.Is(errB, ErrRemote) {
		return errB
	}
	// Local cancellation takes precedence even if both notes were rejected.
	if err := ctx.Err(); err != nil {
		return err
	}
	if errA != nil {
		errA = fmt.Errorf("CA: %w", errA)
	}
	if errB != nil {
		errB = fmt.Errorf("mirror: %w", errB)
	}
	if errA != nil || errB != nil {
		return errors.Join(errA, errB)
	}
	return ErrRemote
}

func (client GenerationPublicClient) prepare(ctx context.Context) (prepared publicGenerationRead, resultErr error) {
	if ctx == nil || client.State == nil || client.LogNumber == 0 || client.Timeout <= 0 ||
		client.Limits.validate() != nil || client.Limits.MaxEntryBundleBytes <= 0 {
		return prepared, errInput
	}
	if err := ctx.Err(); err != nil {
		return prepared, err
	}
	for _, limit := range []int64{client.Limits.MaxCheckpointBytes, client.Limits.MaxLandmarkBytes, client.Limits.MaxEntryBundleBytes} {
		if _, err := gzipEncodedLimit(limit); err != nil {
			return prepared, errInput
		}
	}
	now := time.Now().UTC()
	selected, err := client.State.ReadGeneration(ctx, now)
	if err != nil {
		return prepared, err
	}
	document := selected.Document
	if !document.AllowsSource("c2sp-public") || document.Public == nil ||
		document.Mode != certificate.TrustPKIX || document.Revocation != "crl" ||
		client.LogNumber < document.LogRange.First || client.LogNumber > document.LogRange.Last ||
		now.Unix() >= document.ExpiresAt || !publicCAAdvertisesPrefix(document.CACertificateDER, document.Public.CAPrefixURL) {
		return prepared, errInput
	}
	ca, err := mldsa.NewPublicKey(mldsa.MLDSA44(), document.Instance.CAPublic)
	if err != nil {
		return prepared, err
	}
	if _, err := certificate.ValidateRevocationIssuer(document.CACertificateDER, document.Instance.CAID, ca); err != nil {
		return prepared, err
	}
	roots, err := rootPool(document.Public.TransportRootsDER)
	if err != nil {
		return prepared, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	options := ClientOptions{Timeout: client.Timeout, MaxRequestBytes: int64(client.Limits.MaxPolicyBytes),
		MaxResponseBytes: max(client.Limits.MaxCheckpointBytes, client.Limits.MaxLandmarkBytes,
			client.Limits.MaxEntryBundleBytes, int64(document.MaxCRLBytes))}
	defer func() {
		if resultErr != nil {
			prepared.close()
		}
	}()
	for _, endpoint := range []string{document.Public.CAPrefixURL, document.Public.MirrorPrefixURL, document.Public.CRLURL} {
		rpc, err := NewPublicClient(endpoint, tlsConfig, options)
		if err != nil {
			return prepared, err
		}
		prepared.clients = append(prepared.clients, rpc)
	}
	der, err := prepared.clients[2].readExact(ctx, int64(document.MaxCRLBytes), "application/pkix-crl")
	if err != nil {
		return prepared, err
	}
	if _, err := client.State.RefreshGenerationCRL(ctx, selected.Version, selected.Digest, der, time.Now().UTC()); err != nil {
		return prepared, err
	}
	prepared.view, err = client.State.OpenVerifier(ctx, client.LogNumber, der, time.Now().UTC())
	if err != nil {
		return prepared, err
	}
	prepared.snapshot, err = prepared.view.Snapshot(ctx, time.Now().UTC())
	if err != nil {
		return prepared, err
	}
	if prepared.snapshot.Version != selected.Version || prepared.snapshot.Digest != selected.Digest {
		return prepared, truststate.ErrGenerationChanged
	}
	origin, err := certificate.LogOrigin(document.Instance.CAID, client.LogNumber)
	if err != nil {
		return prepared, err
	}
	mirrorHash := sha256.Sum256([]byte(origin))
	prepared.reader = generationResourceReader(prepared.clients[0], client.LogNumber, client.Limits)
	prepared.reader.MirrorRPC = prepared.clients[1]
	prepared.reader.MirrorLogPath = "/" + hex.EncodeToString(mirrorHash[:])
	return prepared, nil
}
