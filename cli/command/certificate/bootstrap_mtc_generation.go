// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/urfave/cli"
)

func bootstrapMTCGeneration(ctx *cli.Context, payload []byte, version uint64, digest [32]byte, limit int) (result error) {
	if ctx.Bool("local-landmarks") || ctx.Bool("public") || ctx.Duration("generation-timeout") <= 0 {
		return errors.New("generation mode cannot be combined with historical policy modes and requires a positive timeout")
	}
	pin, err := readMTCGenerationPin(ctx, int64(limit))
	if err != nil {
		return err
	}
	document, err := truststate.DecodeTrustGenerationV1(payload, time.Now().UTC(), limit)
	if err != nil {
		return err
	}
	approval := truststate.TrustTransitionApproval{PolicyVersion: version, Digest: digest,
		Validation: truststate.GenerationValidation{Mode: ctx.String("validation-mode"),
			Origin: ctx.String("validation-origin"), Role: ctx.String("validation-role")}}
	if document.Validation != approval.Validation || document.PolicyVersion != version {
		return errors.New("generation validation mode, origin, role or version differs from the independent approval")
	}
	identity, err := pin.Identity()
	if err != nil {
		return err
	}
	documentIdentity, err := document.Instance.Identity()
	if err != nil || documentIdentity != identity {
		return errors.New("generation does not match the pinned CA instance")
	}
	var evidence []byte
	if path := ctx.String("generation-evidence"); path != "" {
		evidence, err = readBoundedMTCFile(path, int64(limit))
		if err != nil {
			return err
		}
	}
	var rpc *transport.Client
	switch approval.Validation.Mode {
	case "local":
		if err := rejectMTCOptions(ctx, "local validation has no remote service",
			"validation-origin", "validation-role", "validation-spki-sha256",
			"distribution-root", "distribution-client-cert", "distribution-client-key"); err != nil {
			return err
		}
	case "delegated":
		approval.ServiceSPKI, err = decodeMTCDigest(ctx.String("validation-spki-sha256"))
		if err != nil {
			return err
		}
		rpc, err = generationTLSClient(ctx, approval.Validation.Origin, limit, ctx.Duration("generation-timeout"))
		if err != nil {
			return err
		}
		defer rpc.CloseIdleConnections()
	default:
		return errors.New("generation validation mode must be local or delegated")
	}
	operation, stop := cautils.CommandContext()
	defer stop()
	operation, cancel := context.WithTimeout(operation, ctx.Duration("generation-timeout"))
	defer cancel()
	state, err := truststate.OpenGenerationFilesForBootstrap(operation, ctx.Args().Get(1), ctx.Args().Get(2),
		pin, limit, ctx.Duration("trust-lock-timeout"))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	var prepared *truststate.PreparedGeneration
	if rpc == nil {
		prepared, err = state.PrepareLocalGeneration(operation, payload, approval, evidence, time.Now().UTC())
	} else {
		prepared, err = (transport.GenerationUpdateClient{RPC: rpc, Store: state.GenerationStore}).Fetch(operation, approval, evidence)
	}
	if err != nil {
		return fmt.Errorf("prepare MTC generation: %w", err)
	}
	applied, err := state.ApplyGeneration(operation, prepared, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("apply MTC generation: %w", err)
	}
	var action string
	switch applied.Application {
	case truststate.GenerationInstalled:
		action = "installed"
	case truststate.GenerationMetadataCompleted:
		action = "completed already anchored metadata; no PKI effect replayed"
	case truststate.GenerationAlreadyConsistent:
		action = "already consistent; no write"
	default:
		return errors.New("unknown generation application result")
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "MTC generation %d %s (SHA-256 %x)\n", applied.Version, action, applied.Digest)
	return err
}

func generationTLSClient(ctx *cli.Context, origin string, limit int, timeout time.Duration) (*transport.Client, error) {
	rootPEM, err := readBoundedMTCFile(ctx.String("distribution-root"), int64(limit))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("invalid generation transport roots")
	}
	certPEM, err := readBoundedMTCFile(ctx.String("distribution-client-cert"), int64(limit))
	if err != nil {
		return nil, err
	}
	keyPEM, err := readBoundedMTCFile(ctx.String("distribution-client-key"), int64(limit))
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM[:cap(keyPEM)])
	identity, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return transport.NewClient(origin, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots,
		Certificates: []tls.Certificate{identity}}, transport.ClientOptions{
		Timeout: timeout, MaxRequestBytes: int64(limit), MaxResponseBytes: 2*int64(limit) + 4096})
}
