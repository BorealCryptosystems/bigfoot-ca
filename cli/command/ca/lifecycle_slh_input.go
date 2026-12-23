// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cryptoutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func slhLifecycleInput(path string, maxBytes int64) (
	[][]byte, jose.ProofV1Certificate, bool, error,
) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, false, nil
	}
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, nil, false, err
	}
	if maxBytes <= 0 || maxBytes == int64(^uint64(0)>>1) {
		return nil, nil, false, errors.Join(
			errors.New("invalid --slh-max-bytes"), file.Close())
	}
	probeLimit := maxBytes + 1
	if probeLimit > utils.CompositePEMProbeBytes+1 {
		probeLimit = utils.CompositePEMProbeBytes + 1
	}
	probe, readErr := io.ReadAll(io.LimitReader(file, probeLimit))
	if readErr != nil {
		return nil, nil, false, errors.Join(readErr, file.Close())
	}
	first, _ := pem.Decode(utils.StripBOMPrefix(probe))
	if first == nil || first.Type != "CERTIFICATE" ||
		!slhLifecycleCertificateOID(first.Bytes) {
		return nil, nil, false, file.Close()
	}
	if int64(len(probe)) > maxBytes || info.Size() > maxBytes {
		return nil, nil, true, errors.Join(
			errors.New("SLH certificate bundle exceeds --slh-max-bytes"),
			file.Close())
	}
	more, readErr := io.ReadAll(io.LimitReader(file,
		maxBytes-int64(len(probe))+1))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, nil, true, err
	}
	encoded := append(probe, more...)
	if int64(len(encoded)) > maxBytes {
		return nil, nil, true,
			errors.New("SLH certificate bundle exceeds --slh-max-bytes")
	}
	chain := make([][]byte, 0, maxCompositeCLIChainCertificates)
	remaining := bytes.TrimSpace(utils.StripBOMPrefix(encoded))
	for len(remaining) != 0 {
		if len(chain) == maxCompositeCLIChainCertificates {
			return nil, nil, true,
				errors.New("SLH certificate bundle exceeds 33 certificates")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, nil, true, errors.New("SLH certificate bundle is invalid")
		}
		chain = append(chain, block.Bytes)
		remaining = bytes.TrimSpace(rest)
	}
	if len(chain) == 0 {
		return nil, nil, true, errors.New("SLH certificate bundle is empty")
	}
	leaf, err := jose.ParseProofV1Certificate(chain[0],
		utils.SLHDERLimits(maxBytes))
	if err != nil {
		return nil, nil, true, errors.New("SLH certificate bundle leaf is invalid")
	}
	return chain, leaf, true, nil
}

func slhLifecycleCertificateOID(der []byte) bool {
	return utils.SLHCertificateOID(der) || composite.HasRFC10073CertificateSignature(der)
}

func slhLifecycleSigner(ctx *cli.Context, keyPath string,
	leaf jose.ProofV1Certificate, maxBytes int64,
) (crypto.Signer, []byte, error) {
	if leaf == nil {
		return nil, nil, errors.New("SLH certificate is unavailable")
	}
	keyIsKMS := slhLifecycleKMSURI(keyPath)
	if ctx.String("kms") != "" && !keyIsKMS &&
		!slhLifecycleKMSURI(ctx.String("private-key")) {
		return nil, nil, errors.New("--kms cannot select a local SLH lifecycle key")
	}
	if keyIsKMS {
		signer, err := cryptoutil.CreateSigner(ctx.String("kms"), keyPath)
		if err != nil {
			return nil, nil, err
		}
		return slhCheckSigner(signer, leaf)
	}
	if _, err := os.Lstat(keyPath); err != nil {
		return nil, nil, errors.New("SLH lifecycle key file is unavailable")
	}
	encoded, err := slhReadLimited(keyPath, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	defer clear(encoded)
	block, rest := pem.Decode(encoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("SLH lifecycle key must be one PEM block")
	}
	var password []byte
	passwordPath := ctx.String("password-file")
	if passwordPath == "" {
		passwordPath = ctx.String("provisioner-password-file")
	}
	if passwordPath != "" {
		password, err = slhReadPassword(passwordPath, maxBytes)
		if err != nil {
			return nil, nil, err
		}
	}
	public, err := leaf.SubjectPublicKey()
	if err != nil {
		clear(password)
		return nil, nil, err
	}
	if _, isSLH := public.(*slhdsa.PublicKey); isSLH &&
		(block.Type != "ENCRYPTED PRIVATE KEY" || len(password) == 0) {
		clear(password)
		return nil, nil, errors.New("local SLH lifecycle key requires encrypted PKCS#8 and a password file")
	}
	options := []pemutil.Options{pemutil.WithFilename(keyPath)}
	if len(password) != 0 {
		options = append(options, pemutil.WithPassword(password))
	}
	parsed, err := pemutil.Parse(encoded, options...)
	if err != nil {
		clear(password)
		return nil, nil, err
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		clear(password)
		return nil, nil, errors.New("lifecycle key is not a signer")
	}
	selected, _, err := slhCheckSigner(signer, leaf)
	if err != nil {
		clear(password)
		return nil, nil, err
	}
	return selected, password, nil
}

func slhCheckSigner(signer crypto.Signer,
	leaf jose.ProofV1Certificate,
) (crypto.Signer, []byte, error) {
	if signer == nil || signer.Public() == nil {
		return nil, nil, errors.New("SLH lifecycle signer is invalid")
	}
	var spki []byte
	var err error
	if key, ok := signer.Public().(*slhdsa.PublicKey); ok {
		spki, err = slhdsa.MarshalSPKI(key)
	} else {
		spki, err = x509.MarshalPKIXPublicKey(signer.Public())
	}
	if err != nil || !bytes.Equal(spki, leaf.SubjectPublicKeyInfoDER()) {
		return nil, nil, errors.New("SLH lifecycle signer does not match certificate")
	}
	return signer, nil, nil
}

func slhReadLimited(path string, maxBytes int64) ([]byte, error) {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	encoded, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	if int64(len(encoded)) > maxBytes {
		clear(encoded)
		return nil, errors.New("SLH lifecycle file exceeds --slh-max-bytes")
	}
	return encoded, nil
}

func slhReadPassword(path string, maxBytes int64) ([]byte, error) {
	encoded, err := slhReadLimited(path, maxBytes)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimRightFunc(encoded, unicode.IsSpace)
	clear(encoded[len(trimmed):])
	return trimmed, nil
}

func slhLifecycleKMSURI(path string) bool {
	if filepath.IsAbs(path) {
		return false
	}
	typ, err := kms.TypeOf(path)
	return err == nil && typ != kmsapi.DefaultKMS
}

func slhLifecyclePathsAlias(first, second string) bool {
	if sameCompositePath(first, second) {
		return true
	}
	canonical := func(path string) (string, error) {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		resolved, err := filepath.EvalSymlinks(absolute)
		if err == nil {
			return resolved, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
		if err != nil {
			return "", err
		}
		return filepath.Join(parent, filepath.Base(absolute)), nil
	}
	a, errA := canonical(first)
	b, errB := canonical(second)
	if errA != nil || errB != nil {
		return true
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
