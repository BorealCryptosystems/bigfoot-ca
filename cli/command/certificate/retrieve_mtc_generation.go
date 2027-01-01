// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/urfave/cli"
)

func mtcGenerationRetrieveFlags() []cli.Flag {
	return append(mtcGenerationIdentityFlags(),
		cli.BoolFlag{Name: "generation", Usage: "Retrieve using an existing pinned trust generation and its explicit acquisition mode; no migration or fallback"},
		cli.StringFlag{Name: "source", Usage: "Select a source approved by the active trust generation. Defaults to Distribution. Never retries another source"},
		cli.UintFlag{Name: "log-number", Usage: "Log number under the pinned CA instance (1..65535)"},
		cli.StringFlag{Name: "crl-file", Usage: "Current DER CRL to validate and anchor; public C2SP instead uses the generation's exact CRL URL"},
	)
}

// Each reader owns its existing pair and optional private transport. Public and
// LDP transports remain owned by their SDK calls. No legacy state is opened.
type generationMTCReader struct {
	files              *truststate.GenerationFiles
	view               *truststate.GenerationVerifier
	source             string
	continuity         bool
	trust              mtccert.Trust
	crl                []byte
	log                uint16
	limit              int
	timeout            time.Duration
	observationTimeout time.Duration
	limits             transport.GenerationDistributionLimits
	rpc                *transport.Client
}

func (reader *generationMTCReader) close() error {
	if reader.rpc != nil {
		reader.rpc.CloseIdleConnections()
	}
	return reader.files.Close()
}

func openGenerationMTCReader(operation context.Context, ctx *cli.Context, payload []byte, limit int) (reader *generationMTCReader, result error) {
	if err := rejectMTCOptions(ctx, "the generation selects distribution; do not override it with --public", "public"); err != nil {
		return nil, err
	}
	log := ctx.Uint("log-number")
	if log == 0 || log > 65535 {
		return nil, errors.New("generation retrieval requires --log-number in 1..65535")
	}
	representation := ctx.String("representation")
	if representation != "standalone" && representation != "landmark-relative" {
		return nil, errors.New("invalid MTC certificate representation")
	}
	pin, err := readMTCGenerationPin(ctx, int64(limit))
	if err != nil {
		return nil, err
	}
	files, err := truststate.OpenGenerationFilesForUse(operation, ctx.String("trust-state-config"), ctx.String("trust-state-anchor"), pin, limit, ctx.Duration("trust-lock-timeout"))
	if err != nil {
		return nil, err
	}
	candidate := &generationMTCReader{files: files, observationTimeout: ctx.Duration("trust-lock-timeout"), log: uint16(log), limit: limit}
	defer func() {
		if result != nil {
			result = errors.Join(result, candidate.close())
		}
	}()
	selected, err := files.ReadGeneration(operation, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if selected.Digest != sha256.Sum256(payload) {
		return nil, errors.New("supplied generation policy differs from the active durable document")
	}
	mode := selected.Document.Distribution
	if ctx.IsSet("source") {
		mode = ctx.String("source")
		if mode == "" || mode == "none" || !selected.Document.AllowsSource(mode) {
			return nil, errors.New("source is not approved by this generation")
		}
	}
	candidate.source = mode
	candidate.continuity = selected.Document.Continuity != nil
	if err := candidate.configure(ctx, representation); err != nil {
		return nil, err
	}
	if mode == "c2sp-public" {
		candidate.view, err = candidate.publicClient().OpenTrust(operation)
	} else {
		if selected.Document.Revocation == "crl" {
			candidate.crl, err = readRequiredGenerationCRL(ctx.String("crl-file"), int64(selected.Document.MaxCRLBytes))
			if err != nil {
				return nil, err
			}
			_, err = files.RefreshGenerationCRL(operation, selected.Version, selected.Digest, candidate.crl, time.Now().UTC())
			if err != nil {
				return nil, err
			}
		} else if ctx.IsSet("crl-file") {
			return nil, errors.New("--crl-file is not applicable to this revocation policy")
		}
		candidate.view, err = files.OpenVerifier(operation, uint16(log), candidate.crl, time.Now().UTC())
	}
	if err != nil {
		return nil, err
	}
	current, err := candidate.view.Snapshot(operation, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if current.Version != selected.Version || current.Digest != selected.Digest {
		return nil, truststate.ErrGenerationChanged
	}
	policy, err := candidate.view.CurrentPolicy(operation, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	candidate.trust = policy.Certificate
	return candidate, nil
}

func (reader *generationMTCReader) configure(ctx *cli.Context, representation string) error {
	mode := reader.source
	private := mode == "c2sp-private" && (reader.continuity || representation == "landmark-relative")
	public := mode == "c2sp-public"
	if !private {
		if err := rejectMTCOptions(ctx, "private distribution options are not used by this generation/representation", "distribution-url", "distribution-root", "distribution-client-cert", "distribution-client-key"); err != nil {
			return err
		}
	}
	if !public {
		if err := rejectMTCOptions(ctx, "entry bundle bounds apply only to public C2SP", "max-entry-bundle-bytes"); err != nil {
			return err
		}
	} else if err := rejectMTCOptions(ctx, "public C2SP uses the generation's CRL URL", "crl-file"); err != nil {
		return err
	}
	if !private && !public {
		return rejectMTCOptions(ctx, "C2SP overrides are not used; LDP bounds belong to its approved generation policy", "distribution-timeout", "max-checkpoint-age", "max-future-skew", "max-checkpoint-bytes", "max-landmark-bytes", "max-active-landmarks", "max-tile-requests")
	}
	timeout, err := time.ParseDuration(ctx.String("distribution-timeout"))
	if err != nil || timeout <= 0 {
		return errors.New("invalid MTC distribution timeout")
	}
	age, err := time.ParseDuration(ctx.String("max-checkpoint-age"))
	if err != nil || age <= 0 {
		return errors.New("invalid MTC checkpoint age")
	}
	skew, err := time.ParseDuration(ctx.String("max-future-skew"))
	if err != nil || skew < 0 {
		return errors.New("invalid MTC checkpoint skew")
	}
	limits := transport.GenerationDistributionLimits{
		MaxCheckpointBytes: ctx.Int64("max-checkpoint-bytes"), MaxLandmarkBytes: ctx.Int64("max-landmark-bytes"),
		MaxActiveLandmarks: ctx.Int("max-active-landmarks"), MaxTileRequests: ctx.Int("max-tile-requests"),
		MaxPolicyBytes: reader.limit, MaxEntryBundleBytes: ctx.Int64("max-entry-bundle-bytes"),
		MaxCheckpointAge: age, MaxFutureSkew: skew,
	}
	if limits.MaxCheckpointBytes <= 0 || limits.MaxCheckpointBytes >= math.MaxInt || limits.MaxLandmarkBytes <= 0 || limits.MaxLandmarkBytes >= math.MaxInt ||
		limits.MaxActiveLandmarks <= 0 || limits.MaxActiveLandmarks > 256 || limits.MaxTileRequests <= 0 ||
		public && (limits.MaxEntryBundleBytes <= 0 || limits.MaxEntryBundleBytes >= math.MaxInt) {
		return errors.New("invalid MTC distribution bounds")
	}
	reader.timeout, reader.limits = timeout, limits
	if private {
		reader.rpc, err = openMTCDistributionRPC(ctx, reader.limit, timeout, max(limits.MaxCheckpointBytes, limits.MaxLandmarkBytes))
		return err
	}
	return nil
}

func (reader *generationMTCReader) publicClient() transport.GenerationPublicClient {
	return transport.GenerationPublicClient{State: reader.files.GenerationStore, LogNumber: reader.log, Timeout: reader.timeout, Limits: reader.limits}
}

func retrieveMTCGeneration(operation context.Context, ctx *cli.Context, payload []byte, limit int) (result error) {
	reader, err := openGenerationMTCReader(operation, ctx, payload, limit)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, reader.close()) }()
	bundleLimit := ctx.Int64("max-input-bytes")
	if bundleLimit == 0 {
		bundleLimit, err = defaultMTCInputLimit(reader.trust)
		if err != nil {
			return err
		}
	}
	if bundleLimit <= 0 || bundleLimit >= math.MaxInt {
		return errors.New("invalid MTC certificate response limit")
	}
	client, primary, err := fetchMTCOrderBundle(operation, ctx, bundleLimit)
	if err != nil {
		return err
	}
	primaryDER, err := decodeMTCBundle(primary.PEM, reader.trust)
	if err != nil {
		return err
	}
	if ctx.String("representation") == "standalone" {
		if reader.continuity {
			return reader.writeRetrieved(operation, primaryDER, nil, ctx.Args().Get(4))
		}
		if _, err := reader.view.VerifyStandalone(operation, primaryDER, time.Now().UTC()); err != nil {
			return err
		}
		return reader.writeValidatedCertificate(operation, primaryDER, ctx.Args().Get(4), nil)
	}
	alternateURL, err := soleMTCAlternateURL(primary)
	if err != nil {
		return err
	}
	alternate, err := client.FetchMTCBundleContext(operation, alternateURL, bundleLimit)
	if err != nil {
		return err
	}
	if alternate.Pending {
		return errors.New("landmark-relative MTC certificate is still pending")
	}
	return reader.writeRelative(operation, primaryDER, alternate, ctx.Args().Get(4))
}

// Each CLI retrieval holds its exclusive file pair for this operation only.
// A certificate or output error after acquisition must not suggest that a
// verified checkpoint was rolled back. Inspect locally, without revealing H,
// delegating the check, reopening the network or accepting any certificate.
func (reader *generationMTCReader) relativeResult(operation context.Context, result error) error {
	if result == nil || errors.Is(result, truststate.ErrHeadAdvanced) {
		return result
	}
	// Cancellation or an expired validation must not mask an already
	// committed update. The local anchor can still be inspected, even
	// with incomplete metadata, but cannot authorize any delivery here.
	observe, cancel := context.WithTimeout(context.WithoutCancel(operation), reader.observationTimeout)
	defer cancel()
	heads, err := reader.files.ExportGenerationHeads(observe)
	if err != nil {
		return errors.Join(result, err)
	}
	id, before := reader.view.CapturedHead()
	if heads.Instance != id {
		return errors.Join(result, truststate.ErrGenerationChanged)
	}
	for _, after := range heads.Heads {
		if after.Log == before.Log && after.Size > before.Size {
			return errors.Join(truststate.ErrHeadAdvanced, result)
		}
	}
	return result
}

func (reader *generationMTCReader) writeRelative(operation context.Context, primaryDER []byte, alternate ca.MTCBundle, path string) error {
	relativeDER, err := decodeMTCRelativeBundle(alternate.PEM, reader.trust)
	if err != nil {
		return reader.relativeResult(operation, err)
	}
	return reader.writeRetrieved(operation, primaryDER, relativeDER, path)
}

// A covered standalone retrieval uses the very same configured evidence
// source as a relative retrieval. A local source never initiates discovery.
func (reader *generationMTCReader) writeRetrieved(operation context.Context, primaryDER, relativeDER []byte, path string) (result error) {
	defer func() { result = reader.relativeResult(operation, result) }()
	der := primaryDER
	if relativeDER != nil {
		der = relativeDER
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 64 || uint16(leaf.SerialNumber.Uint64()>>48) != reader.log {
		return errors.New("invalid generation MTC serial")
	}
	if relativeDER != nil {
		primary, err := x509.ParseCertificate(primaryDER)
		if err != nil || !bytes.Equal(primary.RawTBSCertificate, leaf.RawTBSCertificate) {
			return errors.New("MTC representations differ for one ACME order")
		}
	}
	if err := reader.view.Current(operation, time.Now().UTC()); err != nil {
		return err
	}
	index := leaf.SerialNumber.Uint64() & (1<<48 - 1)
	var live *truststate.GenerationLiveSubtree
	if reader.timeout > 0 {
		var cancel context.CancelFunc
		operation, cancel = context.WithTimeout(operation, reader.timeout)
		defer cancel()
	}
	switch reader.source {
	case "ldp-amendment-v3":
		acquired, err := (transport.GenerationLDPClient{State: reader.files.GenerationStore, LogNumber: reader.log, MaxPolicyBytes: reader.limit}).Retrieve(operation, der, reader.crl)
		if err != nil {
			return err
		}
		if relativeDER != nil {
			return reader.writeLDPResult(operation, acquired, primaryDER, relativeDER, path)
		}
		if acquired.Certificate == nil || !bytes.Equal(acquired.Certificate.Raw, primaryDER) || acquired.Subtrees == nil {
			return errors.New("LDP did not bind the standalone certificate to active subtrees")
		}
		live = acquired.Subtrees
	case "c2sp-private":
		live, err = (transport.GenerationDistributionClient{State: reader.files.GenerationStore, RPC: reader.rpc, LogNumber: reader.log, Limits: reader.limits}).FetchTrustedSubtree(operation, index, reader.crl)
	case "c2sp-public":
		live, err = reader.publicClient().FetchTrustedSubtree(operation, index)
	case "files", "trusted-update", "none":
		// The writer checks retained subtrees only, offline.
	default:
		return errors.New("unsupported generation distribution mode")
	}
	if err != nil {
		return err
	}
	if relativeDER == nil {
		return reader.writeValidatedCertificate(operation, primaryDER, path, live)
	}
	return reader.writeVerifiedPair(operation, primaryDER, relativeDER, path, live)
}

// The CLI does not provide an older prefix proof. Require the live handle
// for final freshness checks and bind the verdict to the requested bytes.
func (reader *generationMTCReader) writeLDPResult(operation context.Context, acquired transport.GenerationLDPResult, primaryDER, relativeDER []byte, path string) error {
	switch {
	case len(relativeDER) == 0:
		return errors.New("empty landmark-relative certificate")
	case acquired.Certificate == nil:
		return errors.New("LDP returned no verified certificate")
	case !bytes.Equal(acquired.Certificate.Raw, relativeDER):
		return errors.New("LDP verified a different certificate")
	case acquired.Subtrees == nil:
		return errors.New("CLI policy requires active LDP subtrees for delivery")
	}
	return reader.writeVerifiedPair(operation, primaryDER, relativeDER, path, acquired.Subtrees)
}

func (reader *generationMTCReader) writeVerifiedPair(operation context.Context, primaryDER, relativeDER []byte, path string, live *truststate.GenerationLiveSubtree) error {
	if live != nil {
		if _, err := live.VerifyStandalone(operation, primaryDER, time.Now().UTC()); err != nil {
			return err
		}
	} else if _, err := reader.view.VerifyStandalone(operation, primaryDER, time.Now().UTC()); err != nil {
		return err
	}
	return reader.writeCertificate(operation, relativeDER, path, live, true)
}

func (reader *generationMTCReader) writeValidatedCertificate(operation context.Context, der []byte, path string, live *truststate.GenerationLiveSubtree) error {
	return reader.writeCertificate(operation, der, path, live, false)
}

func (reader *generationMTCReader) writeCertificate(operation context.Context, der []byte, path string, live *truststate.GenerationLiveSubtree, relative bool) error {
	// A distribution list is not a trust-anchor announcement. Emit only the
	// validated certificate and configured chain, never copy observed properties.
	output := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if reader.trust.Mode == mtccert.TrustPKIX {
		for _, der := range append([][]byte{reader.trust.CACertificateDER}, reader.trust.IntermediateDER...) {
			output = append(output, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
	}
	if live != nil {
		if err := live.Current(operation, time.Now().UTC()); err != nil {
			return err
		}
	}
	if err := reader.view.Current(operation, time.Now().UTC()); err != nil {
		return err
	}
	var err error
	now := time.Now().UTC()
	switch {
	case relative && live != nil:
		_, err = live.VerifyRelative(operation, der, now)
	case relative:
		_, _, err = reader.view.VerifyLandmarkRelative(operation, der, now)
	case reader.continuity && live != nil:
		_, err = live.VerifyStandalone(operation, der, now)
	case reader.continuity:
		_, err = reader.view.VerifyStandalone(operation, der, now)
	}
	if err != nil {
		return err
	}
	if err := writeExclusiveMTCFile(path, output); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("write generation-validated MTC certificate: output already exists: %w", err)
		}
		return fmt.Errorf("write generation-validated MTC certificate: %w", err)
	}
	return nil
}
