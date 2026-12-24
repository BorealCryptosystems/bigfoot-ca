// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"unicode"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func newSLHProofAdminClient(ctx *cli.Context, caURL, root string,
	opts []ca.ClientOption,
) (*ca.AdminClient, bool, error) {
	certPath := ctx.String("admin-cert")
	if certPath == "" {
		return nil, false, nil
	}
	info, err := os.Stat(certPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, nil
	}
	policy, err := utils.SLHProofPolicy(ctx)
	if err != nil {
		return nil, true, err
	}
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return nil, true, err
	}
	encoded, err := slhAdminReadLimited(certPath, policy.BodyBytes)
	if err != nil {
		return nil, true, err
	}
	first, _ := pem.Decode(bytes.TrimSpace(encoded))
	if first == nil {
		return nil, false, nil
	}
	leaf, err := composite.ParseSLHCertificate(first.Bytes,
		utils.SLHDERLimits(maxBytes))
	if err != nil {
		if utils.SLHCertificateOID(first.Bytes) {
			return nil, true, errors.New("SLH admin certificate is invalid")
		}
		return nil, false, nil
	}
	if int64(len(first.Bytes)) > policy.CertificateDERBytes {
		return nil, true, errors.New("SLH admin certificate exceeds its DER limit")
	}
	chain, err := slhAdminCertificateChain(encoded, policy.MaxCertificates,
		policy.CertificateDERBytes, policy.ChainDERBytes)
	if err != nil {
		return nil, true, err
	}
	keyPath := ctx.String("admin-key")
	if keyPath == "" {
		return nil, true, errors.New("SLH admin proof requires --admin-key")
	}
	keyEncoded, err := slhAdminReadLimited(keyPath, maxBytes)
	if err != nil {
		return nil, true, err
	}
	defer clear(keyEncoded)
	block, rest := pem.Decode(keyEncoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, true, errors.New("SLH admin key must be one PEM block")
	}
	passwordPath := ctx.String("password-file")
	if passwordPath == "" {
		passwordPath = ctx.String("admin-password-file")
	}
	var password []byte
	if passwordPath != "" {
		password, err = slhAdminReadLimited(passwordPath, maxBytes)
		if err != nil {
			return nil, true, err
		}
		trimmed := bytes.TrimRightFunc(password, unicode.IsSpace)
		clear(password[len(trimmed):])
		password = trimmed
	}
	defer clear(password)
	public, err := leaf.SubjectPublicKey()
	if err != nil {
		return nil, true, err
	}
	if _, isSLH := public.(*slhdsa.PublicKey); isSLH &&
		(block.Type != "ENCRYPTED PRIVATE KEY" || len(password) == 0) {
		return nil, true, errors.New("SLH admin key requires encrypted PKCS#8 and a password file")
	}
	parseOptions := []pemutil.Options{pemutil.WithFilename(keyPath)}
	if len(password) > 0 {
		parseOptions = append(parseOptions, pemutil.WithPassword(password))
	}
	parsed, err := pemutil.Parse(keyEncoded, parseOptions...)
	if err != nil {
		return nil, true, err
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, true, errors.New("SLH admin key is not a signer")
	}
	var spki []byte
	if slh, yes := signer.Public().(*slhdsa.PublicKey); yes {
		spki, err = slhdsa.MarshalSPKI(slh)
	} else {
		spki, err = x509.MarshalPKIXPublicKey(signer.Public())
	}
	if err != nil || !bytes.Equal(spki, leaf.SubjectPublicKeyInfoDER()) {
		return nil, true, errors.New("SLH admin key does not match certificate")
	}
	authorityID := ctx.String("authority-id")
	if authorityID == "" {
		authorityID = ctx.GlobalString("authority-id")
	}
	provisionerID := ctx.String("provisioner-id")
	if provisionerID == "" {
		provisionerID = ctx.GlobalString("provisioner-id")
	}
	if authorityID == "" || provisionerID == "" {
		return nil, true, errors.New("SLH admin proof requires --authority-id and --provisioner-id")
	}
	if ctx.Bool("slh-proof-reference-only") || ctx.GlobalBool("slh-proof-reference-only") {
		chain = nil
	}
	input := api.SLHProofV1ClientInput{
		AuthenticationLeafDER: leaf.RawDER(), PresentedDER: chain,
		Signer: signer, Issuer: provisionerID,
		AuthorityID: authorityID, Policy: policy,
		DERLimits: utils.SLHDERLimits(maxBytes),
	}
	options := append([]ca.ClientOption{ca.WithRootFile(root),
		ca.WithAdminSLHProofV1(input)}, opts...)
	client, err := newOnlineAdminClient(ctx, caURL, options...)
	return client, true, err
}

func slhAdminReadLimited(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 || maxBytes == int64(^uint64(0)>>1) {
		return nil, errors.New("SLH admin file limit is invalid")
	}
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	encoded, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || int64(len(encoded)) > maxBytes {
		clear(encoded)
		return nil, errors.New("SLH admin file exceeds its limit or cannot be read")
	}
	return encoded, nil
}

func slhAdminCertificateChain(encoded []byte, maxCount int,
	maxCertificateBytes, maxChainBytes int64,
) ([][]byte, error) {
	remaining := bytes.TrimSpace(encoded)
	var chain [][]byte
	var total int64
	for len(remaining) != 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" ||
			len(block.Headers) != 0 || len(block.Bytes) == 0 ||
			int64(len(block.Bytes)) > maxCertificateBytes ||
			int64(len(block.Bytes)) > maxChainBytes-total || len(chain) >= maxCount {
			return nil, errors.New("SLH admin certificate chain is invalid or exceeds its limits")
		}
		chain = append(chain, block.Bytes)
		total += int64(len(block.Bytes))
		remaining = bytes.TrimSpace(rest)
	}
	if len(chain) == 0 {
		return nil, errors.New("SLH admin certificate chain is empty")
	}
	return chain, nil
}
