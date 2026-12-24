// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// Reject irrelevant flags before opening a key or contacting the directory.
// In particular, replacement orders always derive the key profile and
// identifiers from the previous certificate.
func checkKEMOptions(ctx *cli.Context, operation string) error {
	if err := checkChallengeFlags(ctx); err != nil {
		return err
	}
	options := ctx.FlagNames()
	if len(options) == 0 {
		// Library callers may construct a CLI context from a Go flag set
		// without command metadata. Keep the unsafe modes closed there too.
		options = []string{
			"offline", "kms", "token", "no-password", "attestation-uri", "curve", "size", "set", "set-file",
			"force", "daemon", "private-key", "mtls", "exec", "pid", "pid-file", "signal",
			"expires-in", "renew-period", "rekey-period", "kty", "ca-url",
		}
	}
	for _, name := range options {
		if !ctx.IsSet(name) {
			continue
		}
		switch name {
		case "f", "force":
			return errors.New("--force is not supported for KEM orders")
		case "client-cert", "client-key", "client-key-password-file", "context", "acme", "root", "ca-root", "password-file", "acme-account-file", "acme-account-password-file",
			"order-file", "webroot", "standalone", "http-listen", "acme-challenge", "tls-alpn-listen":
			continue
		case "kty", "kem-enrollment", "provisioner", "issuer", "san", "contact", "acme-account-algorithm",
			"ca-url", "not-before", "not-after":
			if operation == "certificate" {
				continue
			}
		case "out", "output-file":
			if operation == "renew" {
				continue
			}
		case "out-cert", "out-key":
			if operation == "rekey" {
				continue
			}
		}
		return fmt.Errorf("--%s is not supported for KEM %s", name, operation)
	}
	if ctx.IsSet("ca-url") && ctx.IsSet("acme") || ctx.IsSet("http-listen") && ctx.String("webroot") != "" {
		return errors.New("conflicting KEM directory or HTTP-01 options")
	}
	if ctx.IsSet("contact") || ctx.IsSet("acme-account-algorithm") {
		if _, err := os.Lstat(ctx.String("acme-account-file")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("contact and account algorithm apply only when creating an ACME account")
		}
	}
	return nil
}

// An unverified ACME result cannot establish the PKI effect. Report the
// last local observation, never the private URL or a remote error body.
func kemOrderFailure(file, stage string) error {
	return fmt.Errorf("KEM issuance outcome unknown (%s), use --retrieve-order with --order-file %q", stage, file)
}

func kemInstallFailure(file string, err error) error {
	return fmt.Errorf("KEM certificate verified but not installed, use --retrieve-order with --order-file %q: %w", file, err)
}

// Use the same number and spacing of observations as the ordinary ACME
// flow. Each request also has the ACME client's HTTP timeout. The first
// read is immediate. Only POST-as-GET reads can repeat.
const kemOrderReads = 10

var errKEMOrderStillProcessing = errors.New("KEM order still processing")

func waitKEMOrder(ctx context.Context, client *ca.ACMEClient, original *acme.Order, target acme.Status) (*acme.Order, error) {
	if original == nil || (target != acme.StatusReady && target != acme.StatusValid) {
		return nil, errors.New("invalid KEM order observation")
	}
	for attempt := 0; attempt < kemOrderReads; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Second):
			}
		}
		current, err := client.GetOrderContext(ctx, original.ID)
		if err != nil {
			return nil, err
		}
		if current == nil || current.FinalizeURL != original.FinalizeURL ||
			current.PopKey != original.PopKey || current.Replaces != original.Replaces {
			return nil, errors.New("changed KEM order binding")
		}
		if current.Status == target {
			return current, nil
		}
		if target == acme.StatusReady && current.Status != acme.StatusPending ||
			target == acme.StatusValid && current.Status != acme.StatusProcessing {
			return nil, errors.New("unexpected KEM order state")
		}
	}
	if target == acme.StatusValid {
		return nil, errKEMOrderStillProcessing
	}
	return nil, errors.New("KEM order still pending")
}

func completeKEMOrder(operation context.Context, ctx *cli.Context, client *ca.ACMEClient, order *acme.Order, key *mlkem.PrivateKey,
	payload []byte, replaces, file string,
) (*x509.Certificate, []*x509.Certificate, error) {
	if err := verifyKEMOrderReplacement(order, replaces); err != nil {
		return nil, nil, kemOrderFailure(file, "order created with unexpected replacement identifier")
	}
	if err := authorizeKEMOrder(operation, ctx, client, order, key, payload); err != nil {
		return nil, nil, kemOrderFailure(file, "order created, authorization not confirmed")
	}
	if _, err := waitKEMOrder(operation, client, order, acme.StatusReady); err != nil {
		return nil, nil, kemOrderFailure(file, "challenges submitted, readiness not confirmed")
	}
	if err := client.FinalizePoPOrderContext(operation, order.FinalizeURL); err != nil {
		return nil, nil, kemOrderFailure(file, "ready, finalization not confirmed")
	}
	issued, err := waitKEMOrder(operation, client, order, acme.StatusValid)
	if errors.Is(err, errKEMOrderStillProcessing) {
		return nil, nil, kemOrderFailure(file, "processing after finalization")
	}
	if err != nil {
		return nil, nil, kemOrderFailure(file, "finalization acknowledged, issuance not confirmed")
	}
	// Bigfoot assigns the certificate resource from the order ID. Do not
	// sign a request to any other resource supplied in the order response.
	id := path.Base(order.ID)
	expected := strings.TrimSuffix(order.ID, "/order/"+id) + "/certificate/pop-" + id
	if issued.CertificateURL != expected {
		return nil, nil, kemOrderFailure(file, "valid order, unexpected certificate URL")
	}
	leaf, chain, err := client.GetCertificateContext(operation, issued.CertificateURL)
	if err != nil || leaf == nil {
		return nil, nil, kemOrderFailure(file, "valid order, certificate unavailable")
	}
	return leaf, chain, nil
}
