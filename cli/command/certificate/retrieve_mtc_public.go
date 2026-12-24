// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"context"
	"crypto/sha256"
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

func openPublicMTCReader(ctx *cli.Context, policy []byte,
	initial mtccert.Trust,
) (*truststate.Store, transport.PublicDistributionClient, error) {
	configPath := ctx.String("trust-state-config")
	anchorPath := ctx.String("trust-state-anchor")
	if configPath == "" || anchorPath == "" {
		return nil, transport.PublicDistributionClient{},
			errors.New("public MTC requires two existing trust-state files")
	}
	for _, path := range []string{configPath, anchorPath} {
		if _, err := os.Stat(path); err != nil {
			return nil, transport.PublicDistributionClient{}, err
		}
	}
	policyLimit := ctx.Int64("max-policy-bytes")
	checkpointLimit := ctx.Int64("max-checkpoint-bytes")
	landmarkLimit := ctx.Int64("max-landmark-bytes")
	activeLimit := ctx.Int("max-active-landmarks")
	tileLimit := ctx.Int("max-tile-requests")
	entryLimit := ctx.Int64("max-entry-bundle-bytes")
	timeout, timeoutErr := time.ParseDuration(ctx.String("distribution-timeout"))
	maxAge, ageErr := time.ParseDuration(ctx.String("max-checkpoint-age"))
	skew, skewErr := time.ParseDuration(ctx.String("max-future-skew"))
	if policyLimit <= 0 || policyLimit >= math.MaxInt ||
		checkpointLimit <= 0 || checkpointLimit >= math.MaxInt ||
		landmarkLimit <= 0 || landmarkLimit >= math.MaxInt ||
		activeLimit <= 0 || tileLimit <= 0 ||
		entryLimit <= 0 || entryLimit >= math.MaxInt ||
		timeoutErr != nil || timeout <= 0 || ageErr != nil || maxAge <= 0 ||
		skewErr != nil || skew < 0 {
		return nil, transport.PublicDistributionClient{},
			errors.New("invalid public MTC distribution bounds")
	}
	identity, err := mtccert.TrustStateIdentity(initial)
	if err != nil {
		return nil, transport.PublicDistributionClient{}, err
	}
	state, err := truststate.Open(configPath, anchorPath, identity,
		int(policyLimit))
	if err != nil {
		return nil, transport.PublicDistributionClient{}, err
	}
	snapshot, err := state.Snapshot()
	if err != nil || snapshot.Digest != sha256.Sum256(policy) ||
		!bytes.Equal(snapshot.Payload, policy) {
		return nil, transport.PublicDistributionClient{},
			errors.Join(errors.New("public MTC policy differs from pinned state"),
				state.Close())
	}
	reader := transport.PublicDistributionClient{
		State: state, Timeout: timeout, MaxPolicyBytes: int(policyLimit),
		MaxCheckpointBytes:  checkpointLimit,
		MaxLandmarkBytes:    landmarkLimit,
		MaxActiveLandmarks:  activeLimit,
		MaxTileRequests:     tileLimit,
		MaxEntryBundleBytes: entryLimit,
		MaxCheckpointAge:    maxAge, MaxFutureSkew: skew,
	}
	return state, reader, nil
}

func retrievePublicMTCBundle(operation context.Context, ctx *cli.Context, client *ca.ACMEClient,
	primary ca.MTCBundle, limit int64, policy []byte,
	initial mtccert.Trust, representation, outputPath string,
) (result error) {
	state, reader, err := openPublicMTCReader(ctx, policy, initial)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	requestContext, cancel := context.WithTimeout(operation,
		reader.Timeout)
	defer cancel()
	primaryDER, err := decodeMTCBundle(primary.PEM, initial)
	if err != nil {
		return fmt.Errorf("invalid standalone MTC bundle: %w", err)
	}
	if representation == "standalone" {
		verified, err := reader.OpenTrust(requestContext)
		if err != nil {
			return err
		}
		if _, err := verified.VerifyStandalone(primaryDER); err != nil {
			return err
		}
		return writeExclusiveMTCFile(outputPath, primary.PEM)
	}
	if representation != "landmark-relative" {
		return errors.New("MTC order has no landmark-relative alternative")
	}
	alternateURL, err := soleMTCAlternateURL(primary)
	if err != nil {
		return err
	}
	alternative, err := fetchPublicMTCAlternative(requestContext,
		client, alternateURL, limit)
	if err != nil {
		return err
	}
	relativeDER, err := decodeMTCRelativeBundle(alternative.PEM, initial)
	if err != nil {
		return err
	}
	relativeCertificate, err := x509.ParseCertificate(relativeDER)
	if err != nil || relativeCertificate.SerialNumber == nil ||
		relativeCertificate.SerialNumber.Sign() <= 0 ||
		relativeCertificate.SerialNumber.BitLen() > 64 ||
		uint16(relativeCertificate.SerialNumber.Uint64()>>48) != initial.LogNumber {
		return errors.New("landmark-relative MTC serial is invalid")
	}
	index := relativeCertificate.SerialNumber.Uint64() & (1<<48 - 1)
	if index >= merkle.MaxTreeSize {
		return errors.New("landmark-relative MTC index is invalid")
	}
	verified, err := reader.FetchTrustedSubtree(requestContext, index)
	if err != nil {
		return err
	}
	primaryCertificate, err := verified.VerifyStandalone(primaryDER)
	if err != nil {
		return err
	}
	if relativeCertificate.SerialNumber.Cmp(primaryCertificate.SerialNumber) != 0 ||
		!bytes.Equal(relativeCertificate.RawTBSCertificate,
			primaryCertificate.RawTBSCertificate) {
		return errors.New("MTC representations differ for one ACME order")
	}
	if _, err := verified.Verify(relativeDER); err != nil {
		return err
	}
	if err := verified.VerifyProperties(alternative.AnchorID,
		alternative.Groups); err != nil {
		return err
	}
	return writeExclusiveMTCFile(outputPath, alternative.PEM)
}

func fetchPublicMTCAlternative(ctx context.Context,
	client *ca.ACMEClient, url string, limit int64,
) (ca.MTCBundle, error) {
	if client == nil || url == "" {
		return ca.MTCBundle{}, errors.New("MTC alternative is unavailable")
	}
	for {
		if err := ctx.Err(); err != nil {
			return ca.MTCBundle{}, err
		}
		bundle, err := client.FetchMTCBundleContext(ctx, url, limit)
		if err != nil {
			return ca.MTCBundle{}, err
		}
		if !bundle.Pending {
			return bundle, nil
		}
		if bundle.RetryAfter <= 0 {
			return ca.MTCBundle{}, errors.New("MTC retry delay is absent")
		}
		timer := time.NewTimer(bundle.RetryAfter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ca.MTCBundle{}, ctx.Err()
		case <-timer.C:
		}
	}
}
