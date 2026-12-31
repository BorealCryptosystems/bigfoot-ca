// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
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
	if ctx.Bool("preview") {
		if err := rejectMTCOptions(ctx, "policy comparison requires no evidence or delegated transport", "generation-evidence",
			"validation-spki-sha256", "publication-certificate", "distribution-root", "distribution-client-cert", "distribution-client-key"); err != nil {
			return err
		}
		operation, stop := cautils.CommandContext()
		defer stop()
		operation, cancel := context.WithTimeout(operation, ctx.Duration("generation-timeout"))
		defer cancel()
		state, err := truststate.OpenGenerationFilesForInspection(operation, ctx.Args().Get(1), ctx.Args().Get(2), pin, limit, ctx.Duration("trust-lock-timeout"))
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, state.Close()) }()
		current, err := state.ReadGeneration(operation, time.Now().UTC())
		if err != nil {
			return err
		}
		return previewGeneration(ctx, current, document, digest)
	}
	var evidence []byte
	if path := ctx.String("generation-evidence"); path != "" {
		evidence, err = readBoundedMTCFile(path, int64(limit))
		if err != nil {
			return err
		}
	}
	var publicationCertificate []byte
	var rpc *transport.Client
	switch approval.Validation.Mode {
	case "local":
		if err := rejectMTCOptions(ctx, "local validation has no remote service",
			"validation-origin", "validation-role", "validation-spki-sha256", "publication-certificate",
			"distribution-root", "distribution-client-cert", "distribution-client-key"); err != nil {
			return err
		}
	case "delegated":
		approval.ServiceSPKI, err = decodeMTCDigest(ctx.String("validation-spki-sha256"))
		if err != nil {
			return err
		}
		if ctx.IsSet("publication-certificate") {
			if err := rejectMTCOptions(ctx, "publication validation is local",
				"distribution-root", "distribution-client-cert", "distribution-client-key"); err != nil {
				return err
			}
			publicationCertificate, err = readBoundedMTCFile(ctx.String("publication-certificate"), int64(limit))
			if err != nil {
				return err
			}
			if block, rest := pem.Decode(publicationCertificate); block != nil {
				if block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
					return errors.New("publication certificate must be one public TLS leaf")
				}
				publicationCertificate = block.Bytes
			}
			if _, err := x509.ParseCertificate(publicationCertificate); err != nil {
				return errors.New("invalid public TLS publication certificate")
			}
		} else {
			rpc, err = generationTLSClient(ctx, approval.Validation.Origin, limit, ctx.Duration("generation-timeout"))
			if err != nil {
				return err
			}
			defer rpc.CloseIdleConnections()
		}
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
	if publicationCertificate != nil {
		prepared, err = state.PrepareGenerationForPublication(operation, payload, approval, evidence, publicationCertificate, time.Now().UTC())
	} else if rpc == nil {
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

// Compare every canonical policy field, including fields added by future
// versions. Never print raw URLs, roots, key bytes or untrusted text.
func previewGeneration(ctx *cli.Context, current truststate.GenerationSnapshot, document truststate.TrustGenerationV1, digest [32]byte) error {
	fields := func(d truststate.TrustGenerationV1) (map[string]json.RawMessage, error) {
		data, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		var m map[string]json.RawMessage
		err = json.Unmarshal(data, &m)
		return m, err
	}
	old, err := fields(current.Document)
	if err != nil {
		return err
	}
	next, err := fields(document)
	if err != nil {
		return err
	}
	var changed []string
	for k, v := range old {
		if !bytes.Equal(v, next[k]) {
			changed = append(changed, k)
		}
	}
	for k := range next {
		if _, found := old[k]; !found {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	if len(changed) == 0 {
		changed = []string{"none"}
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Current %s (SHA-256 %x)\nPreview %s (SHA-256 %x)\nChanged fields: %s\nPolicy comparison only. No proof verified or generation applied.\n",
		generationPermissions(current.Document), current.Digest, generationPermissions(document), digest, strings.Join(changed, ", "))
	return err
}

// generationPermissions reports validated role and source names, never
// reader-specific heads, endpoint URLs, keys or data from an untrusted proof.
func generationPermissions(d truststate.TrustGenerationV1) string {
	text := fmt.Sprintf("generation=%d logs=%d..%d default=%s validation=%s", d.PolicyVersion,
		d.LogRange.First, d.LogRange.Last, d.Distribution, d.Validation.Mode)
	if d.Validation.Role != "" {
		text += " role=" + d.Validation.Role
	}
	text += fmt.Sprintf(" quorum=%d mode=%v revocation=%s purpose=%d", d.MinimumValid, d.Mode, d.Revocation, d.Purpose)
	for _, signer := range d.Cosigners {
		text += fmt.Sprintf(" signer=%q(required=%t,id=%x,algorithm=%q,key-sha256=%x)", signer.Role, signer.Required, signer.ID, signer.Algorithm, sha256.Sum256(signer.Public))
	}
	if d.Continuity == nil {
		return text + " continuity=disabled"
	}
	if d.Resolution != nil {
		text += fmt.Sprintf(" conflict-resolution-log=%d", d.Resolution.Resume.Log)
	}
	p := d.Continuity
	text += fmt.Sprintf(" continuity=per-log bootstrap=%t older-certificate=%t conflict-certificate=%t max-age=%ds future-skew=%ds",
		p.AllowBootstrap, p.AllowOlderCertificate, p.PermitsConflictCertificate(), p.MaxAgeSeconds, p.FutureSkewSeconds)
	for _, source := range p.Sources {
		rights := "checkpoint+subtree-proof"
		switch source {
		case "files":
			rights = "checkpoint+local-proof"
		case "trusted-update":
			rights = "checkpoint+delegated-subtree-validation"
		}
		text += " " + source + "=" + rights
	}
	return text
}
