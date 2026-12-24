// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/urfave/cli"
)

func signingAnchor(ctx *cli.Context, maxBytes int64, limits composite.DERLimits, at time.Time) ([]byte, error) {
	path := ctx.String("ca-root")
	if path == "" {
		path = pki.GetRootCAPath()
	}
	root, err := readSLHRootCertificate(path, maxBytes)
	if err != nil || composite.ValidateMixedTrustAnchor(root, at, limits) != nil {
		return nil, errors.New("missing or invalid certificate signing anchor (--ca-root)")
	}
	return root, nil
}

func verifySigningChain(ctx *cli.Context, root []byte, chain [][]byte, limits composite.DERLimits, at time.Time) (*x509.Certificate, error) {
	expected, err := utils.ExpectedEKUs(ctx)
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 || len(chain) > maxCompositeCLIChainCertificates || composite.CheckTransportChain(chain) != nil {
		return nil, errors.New("invalid signing chain length or encoding")
	}
	path := slices.Clone(chain)
	if bytes.Equal(path[len(path)-1], root) {
		path = path[:len(path)-1]
	}
	if len(path) == 0 {
		return nil, errors.New("missing signing leaf")
	}
	slices.Reverse(path)
	opts := composite.ChainOptions{
		Time: at, DERLimits: limits,
		MaxCertificates: len(path) + 1, MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	var leaf *x509.Certificate
	for _, purpose := range expected {
		opts.Purpose = purpose
		verified, err := composite.VerifyMixedChainWithoutRevocation(root, path, opts)
		if err != nil || len(verified) != len(path)+1 {
			return nil, errors.New("certificate path does not permit every expected usage under the signing anchor")
		}
		leaf = verified[len(path)]
		if leaf == nil || leaf.IsCA || !bytes.Equal(leaf.Raw, chain[0]) || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
			leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
			len(leaf.UnknownExtKeyUsage) != 0 || !slices.Contains(leaf.ExtKeyUsage, purpose) || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
			return nil, errors.New("invalid signing leaf or missing expected usage")
		}
	}
	return leaf, nil
}

func validateACMEPath(ctx *cli.Context, root []byte, chain [][]byte, limits composite.DERLimits) error {
	now := time.Now()
	if composite.ValidateMixedTrustAnchor(root, now, limits) != nil {
		return errors.New("invalid ACME signing anchor")
	}
	leaf, err := verifySigningChain(ctx, root, chain, limits, now)
	if err == nil {
		err = checkSignedOrderKey(ctx, leaf.PublicKey)
	}
	if err != nil {
		return fmt.Errorf("ACME certificate issued, validation failed, not installed. Retain the order file and do not resubmit: %w", err)
	}
	return nil
}

func installIssuedCertificate(path string, data []byte) (result error) {
	defer func() {
		if result != nil {
			result = fmt.Errorf("certificate issued and validated, certificate installation or cleanup failed. Check the destination, retain credentials and do not resubmit: %w", result)
		}
	}()
	file, err := os.CreateTemp(filepath.Dir(path), ".bigfoot-issued-*")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(file.Name())) }()
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Link(file.Name(), path)
}

func validateNativeReplacement(usages []x509.ExtKeyUsage, old *x509.Certificate, spki []byte, response *api.SignResponse, roots *x509.CertPool) error {
	if old == nil || roots == nil || response == nil || len(response.CertChainPEM) == 0 || len(response.CertChainPEM) > maxCompositeCLIChainCertificates {
		return errors.New("missing replacement certificate or signing roots")
	}
	leaf := response.CertChainPEM[0].Certificate
	if leaf == nil || leaf.IsCA || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) ||
		leaf.SerialNumber.Cmp(old.SerialNumber) == 0 || !sameCompositeSubject(old.RawSubject, old.Extensions, leaf) ||
		leaf.KeyUsage != old.KeyUsage || !sameCompositeExtension(old.Extensions, leaf.Extensions, compositeEKU) {
		return errors.New("replacement changed identity, key or usages or reused a serial")
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
	for _, issuer := range response.CertChainPEM[1:] {
		if issuer.Certificate == nil {
			return errors.New("missing replacement issuer")
		}
		opts.Intermediates.AddCert(issuer.Certificate)
	}
	if len(usages) == 0 {
		usages = old.ExtKeyUsage
	}
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	return utils.VerifyNativeUsages(leaf, opts, usages)
}
