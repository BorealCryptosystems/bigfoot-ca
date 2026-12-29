// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"os"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type relativeMTCReader struct {
	trust   mtccert.Trust
	client  transport.DistributionClient
	state   *truststate.Store
	timeout time.Duration
}

func (reader *relativeMTCReader) close() error {
	if reader == nil || reader.state == nil {
		return nil
	}
	return reader.state.Close()
}

func openRelativeMTCReader(ctx *cli.Context, initial mtccert.Trust,
	policyLimit int,
) (*relativeMTCReader, error) {
	configPath := ctx.String("trust-state-config")
	anchorPath := ctx.String("trust-state-anchor")
	if configPath == "" || anchorPath == "" ||
		ctx.String("distribution-url") == "" ||
		ctx.String("distribution-root") == "" ||
		ctx.String("distribution-client-cert") == "" ||
		ctx.String("distribution-client-key") == "" {
		return nil, errors.New("landmark-relative MTC requires trust state and private distribution settings")
	}
	for _, path := range []string{configPath, anchorPath} {
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("MTC trust state must already exist: %w", err)
		}
	}
	timeout, err := time.ParseDuration(ctx.String("distribution-timeout"))
	if err != nil || timeout <= 0 {
		return nil, errors.New("invalid MTC distribution timeout")
	}
	maxAge, err := time.ParseDuration(ctx.String("max-checkpoint-age"))
	if err != nil || maxAge <= 0 {
		return nil, errors.New("invalid MTC checkpoint age")
	}
	skew, err := time.ParseDuration(ctx.String("max-future-skew"))
	if err != nil || skew < 0 {
		return nil, errors.New("invalid MTC checkpoint clock skew")
	}
	checkpointLimit := ctx.Int64("max-checkpoint-bytes")
	landmarkLimit := ctx.Int64("max-landmark-bytes")
	activeLimit := ctx.Int("max-active-landmarks")
	tileLimit := ctx.Int("max-tile-requests")
	if checkpointLimit <= 0 || checkpointLimit >= math.MaxInt ||
		landmarkLimit <= 0 || landmarkLimit >= math.MaxInt ||
		activeLimit <= 0 || tileLimit <= 0 {
		return nil, errors.New("invalid MTC distribution resource limits")
	}
	identity, err := mtccert.TrustStateIdentity(initial)
	if err != nil {
		return nil, fmt.Errorf("invalid initial MTC trust identity: %w", err)
	}
	state, err := truststate.Open(configPath, anchorPath, identity, policyLimit)
	if err != nil {
		return nil, fmt.Errorf("open MTC trust state: %w", err)
	}
	reader, err := prepareRelativeMTCReader(ctx, state, identity,
		policyLimit, timeout, maxAge, skew, checkpointLimit,
		landmarkLimit, activeLimit, tileLimit)
	if err != nil {
		return nil, errors.Join(err, state.Close())
	}
	return reader, nil
}

func prepareRelativeMTCReader(ctx *cli.Context, state *truststate.Store,
	identity string, policyLimit int, timeout, maxAge, skew time.Duration,
	checkpointLimit, landmarkLimit int64, activeLimit, tileLimit int,
) (*relativeMTCReader, error) {
	snapshot, err := state.Snapshot()
	if err != nil {
		return nil, fmt.Errorf("read durable MTC trust policy: %w", err)
	}
	trust, err := transport.DecodeTrustPolicy(snapshot.Payload, time.Now().UTC(), policyLimit)
	if err != nil {
		return nil, fmt.Errorf("invalid durable MTC trust policy: %w", err)
	}
	actual, err := mtccert.TrustStateIdentity(trust)
	if err != nil || actual != identity {
		return nil, errors.New("durable MTC trust identity differs from configured CA")
	}
	rpc, err := openMTCDistributionRPC(ctx, policyLimit, timeout, max(checkpointLimit, landmarkLimit))
	if err != nil {
		return nil, err
	}
	return &relativeMTCReader{
		trust: trust, state: state, timeout: timeout,
		client: transport.DistributionClient{
			RPC: rpc, State: state, LogNumber: trust.LogNumber,
			MaxCheckpointBytes: checkpointLimit,
			MaxLandmarkBytes:   landmarkLimit,
			MaxActiveLandmarks: activeLimit, MaxTileRequests: tileLimit,
			MaxPolicyBytes:   policyLimit,
			MaxCheckpointAge: maxAge, MaxFutureSkew: skew,
		},
	}, nil
}

func retrieveRelativeMTCBundle(operation context.Context, client *ca.ACMEClient, primary ca.MTCBundle,
	limit int64, reader *relativeMTCReader, outputPath string,
) error {
	alternateURL, err := soleMTCAlternateURL(primary)
	if err != nil {
		return err
	}
	primaryDER, err := decodeMTCBundle(primary.PEM, reader.trust)
	if err != nil {
		return fmt.Errorf("invalid standalone MTC bundle: %w", err)
	}
	reader.trust.Now = time.Now().UTC()
	primaryCertificate, err := mtccert.VerifyStandalone(primaryDER, reader.trust)
	if err != nil {
		return fmt.Errorf("invalid standalone MTC proof: %w", err)
	}
	alternative, err := client.FetchMTCBundleContext(operation, alternateURL, limit)
	if err != nil {
		return fmt.Errorf("retrieve landmark-relative MTC certificate: %w", err)
	}
	if alternative.Pending {
		return errors.New("landmark-relative MTC certificate is still pending")
	}
	relativeDER, err := decodeMTCRelativeBundle(alternative.PEM, reader.trust)
	if err != nil {
		return fmt.Errorf("invalid landmark-relative MTC bundle: %w", err)
	}
	relativeCertificate, err := x509.ParseCertificate(relativeDER)
	if err != nil || relativeCertificate.SerialNumber == nil ||
		relativeCertificate.SerialNumber.Sign() <= 0 ||
		relativeCertificate.SerialNumber.BitLen() > 64 ||
		uint16(relativeCertificate.SerialNumber.Uint64()>>48) != reader.trust.LogNumber ||
		!bytes.Equal(relativeCertificate.RawTBSCertificate,
			primaryCertificate.RawTBSCertificate) ||
		relativeCertificate.SerialNumber.Cmp(primaryCertificate.SerialNumber) != 0 {
		return errors.New("landmark-relative MTC certificate differs from standalone issuance")
	}
	index := relativeCertificate.SerialNumber.Uint64() & (1<<48 - 1)
	if index >= merkle.MaxTreeSize {
		return errors.New("invalid landmark-relative MTC index")
	}
	requestContext, cancel := context.WithTimeout(operation, reader.timeout)
	defer cancel()
	verified, err := reader.client.FetchTrustedSubtree(requestContext, index)
	if err != nil {
		return fmt.Errorf("MTC distribution validation failed: %w", err)
	}
	if _, err := verified.Verify(relativeDER); err != nil {
		return fmt.Errorf("landmark-relative MTC proof failed: %w", err)
	}
	if err := verified.VerifyProperties(alternative.AnchorID,
		alternative.Groups); err != nil {
		return fmt.Errorf("landmark-relative MTC properties failed: %w", err)
	}
	return writeExclusiveMTCFile(outputPath, alternative.PEM)
}

func openMTCDistributionRPC(ctx *cli.Context, policyLimit int, timeout time.Duration, responseLimit int64) (*transport.Client, error) {
	rootPEM, err := readBoundedMTCFile(ctx.String("distribution-root"), int64(policyLimit))
	if err != nil {
		return nil, fmt.Errorf("read MTC distribution root: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("invalid MTC distribution TLS root")
	}
	certPEM, err := readBoundedMTCFile(ctx.String("distribution-client-cert"), int64(policyLimit))
	if err != nil {
		return nil, fmt.Errorf("read MTC distribution client certificate: %w", err)
	}
	keyPEM, err := readBoundedMTCFile(ctx.String("distribution-client-key"), int64(policyLimit))
	if err != nil {
		return nil, fmt.Errorf("read MTC distribution client key: %w", err)
	}
	defer clear(keyPEM[:cap(keyPEM)])
	clientCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid MTC distribution client identity: %w", err)
	}
	rpc, err := transport.NewClient(ctx.String("distribution-url"), &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{clientCert},
		MinVersion: tls.VersionTLS13,
	}, transport.ClientOptions{
		Timeout: timeout, MaxRequestBytes: 1, MaxResponseBytes: responseLimit,
	})
	if err != nil {
		return nil, fmt.Errorf("open MTC distribution client: %w", err)
	}
	return rpc, nil
}
