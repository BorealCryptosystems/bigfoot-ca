// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// A PEM input is one root certificate, one signing key, or one cosigner public
// key. 512 KiB accommodates the supported key encodings and bounds memory use.
const mtcInitInputLimit = 512 << 10

func initMTCCACertificate(ctx *cli.Context) error {
	if err := validateMTCInitFlags(ctx); err != nil {
		return err
	}
	logNumber, err := strconv.ParseUint(ctx.String("mtc-log-number"), 10, 16)
	if err != nil || logNumber == 0 {
		return errors.New("invalid MTC log number")
	}
	lastLog := logNumber
	if ctx.IsSet("mtc-last-log-number") {
		lastLog, err = strconv.ParseUint(ctx.String("mtc-last-log-number"), 10, 16)
		if err != nil || lastLog < logNumber {
			return errors.New("invalid MTC last log number")
		}
	}
	maxEntries, err := strconv.ParseUint(ctx.String("mtc-max-entries"), 10, 64)
	if err != nil || maxEntries == 0 || maxEntries > merkle.MaxTreeSize {
		return errors.New("invalid MTC maximum entry count")
	}
	caID, err := base64.StdEncoding.Strict().DecodeString(ctx.String("mtc-ca-id"))
	if err != nil {
		return errors.New("invalid MTC CA ID encoding")
	}
	if _, err := certificate.IssuerName(caID); err != nil {
		return errors.New("invalid MTC CA ID")
	}
	notBefore, err := time.Parse(time.RFC3339, ctx.String("mtc-not-before"))
	if err != nil {
		return errors.New("invalid MTC certificate start time")
	}
	notAfter, err := time.Parse(time.RFC3339, ctx.String("mtc-not-after"))
	if err != nil || !notAfter.After(notBefore) {
		return errors.New("invalid MTC certificate end time")
	}
	prefixes := ctx.StringSlice("mtc-prefix-url")
	encodedPrefixes, err := transport.EncodeC2SPPrefixURLs(prefixes)
	if err != nil {
		return err
	}
	rootPEM, err := readMTCInitFile(ctx.String("root"))
	if err != nil {
		return err
	}
	rootBlock, rest := pem.Decode(rootPEM)
	if rootBlock == nil || rootBlock.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("invalid root certificate PEM")
	}
	root, err := x509.ParseCertificate(rootBlock.Bytes)
	if err != nil {
		return errors.New("invalid root certificate")
	}
	rootSigner, err := readMTCInitRootSigner(ctx.String("key"),
		ctx.String("key-password-file"))
	if err != nil {
		return err
	}
	public, err := readMTCInitCosignerPublic(ctx.String("mtc-ca-public"))
	if err != nil {
		return err
	}
	der, err := createMTCIntermediate(root, rootSigner, public, caID,
		uint16(logNumber), uint16(lastLog), maxEntries, encodedPrefixes, prefixes,
		notBefore, notAfter)
	if err != nil {
		return err
	}
	return writeMTCInitCertificate(ctx.String("mtc-ca-certificate"), der)
}

func validateMTCInitFlags(ctx *cli.Context) error {
	allowed := map[string]bool{
		"mtc-ca-certificate":  true,
		"mtc-ca-public":       true,
		"mtc-ca-id":           true,
		"mtc-log-number":      true,
		"mtc-last-log-number": true,
		"mtc-max-entries":     true,
		"mtc-prefix-url":      true,
		"mtc-not-before":      true,
		"mtc-not-after":       true,
		"root":                true,
		"key":                 true,
		"key-password-file":   true,
	}
	for _, flag := range initCommand().Flags {
		name := strings.Split(flag.GetName(), ",")[0]
		if ctx.IsSet(name) && !allowed[name] {
			return fmt.Errorf("--%s is incompatible with MTC CA certificate creation", name)
		}
	}
	if ctx.NArg() != 0 {
		return errors.New("MTC CA certificate creation accepts no arguments")
	}
	for _, name := range []string{"mtc-ca-certificate", "root", "key",
		"mtc-ca-public", "mtc-ca-id", "mtc-log-number",
		"mtc-max-entries", "mtc-not-before", "mtc-not-after"} {
		if ctx.String(name) == "" {
			return fmt.Errorf("--%s is required for MTC CA certificate creation", name)
		}
	}
	if len(ctx.String("mtc-log-number")) > 5 ||
		len(ctx.String("mtc-last-log-number")) > 5 ||
		len(ctx.String("mtc-max-entries")) > 15 ||
		len(ctx.String("mtc-ca-id")) > 44 ||
		len(ctx.String("mtc-not-before")) > 64 ||
		len(ctx.String("mtc-not-after")) > 64 {
		return errors.New("MTC CA parameter exceeds its encoded limit")
	}
	return nil
}

func readMTCInitRootSigner(keyPath, passwordPath string) (crypto.Signer, error) {
	keyPEM, err := readMTCInitFile(keyPath)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)
	keyBlock, rest := pem.Decode(keyPEM)
	if keyBlock != nil {
		defer clear(keyBlock.Bytes)
	}
	if keyBlock == nil || len(bytes.TrimSpace(rest)) != 0 ||
		(keyBlock.Type == "ENCRYPTED PRIVATE KEY" ||
			keyBlock.Headers["Proc-Type"] == "4,ENCRYPTED") &&
			passwordPath == "" {
		return nil, errors.New("invalid root key PEM or missing password file")
	}
	if passwordPath != "" &&
		keyBlock.Type != "ENCRYPTED PRIVATE KEY" &&
		keyBlock.Headers["Proc-Type"] != "4,ENCRYPTED" {
		return nil, errors.New("root key password file requires an encrypted key")
	}
	var password []byte
	if passwordPath != "" {
		passwordFile, err := readMTCInitFile(passwordPath)
		if err != nil {
			return nil, err
		}
		defer clear(passwordFile)
		password = bytes.TrimRight(passwordFile, "\r\n")
		if len(password) == 0 {
			return nil, errors.New("root key password is empty")
		}
	}
	rootValue, err := pemutil.ParseKey(keyPEM, pemutil.WithPassword(password))
	if err != nil {
		return nil, fmt.Errorf("invalid root signing key: %w", err)
	}
	rootSigner, ok := rootValue.(crypto.Signer)
	if !ok {
		return nil, errors.New("root key does not support certificate signing")
	}
	return rootSigner, nil
}

func readMTCInitCosignerPublic(path string) (*mldsa.PublicKey, error) {
	publicPEM, err := readMTCInitFile(path)
	if err != nil {
		return nil, err
	}
	publicBlock, rest := pem.Decode(publicPEM)
	if publicBlock == nil || publicBlock.Type != "PUBLIC KEY" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid MTC cosigner public key PEM")
	}
	publicValue, err := pemutil.ParseKey(publicPEM)
	if err != nil {
		return nil, err
	}
	public, ok := publicValue.(*mldsa.PublicKey)
	if !ok || public.Parameters().String() != "ML-DSA-44" {
		return nil, errors.New("MTC cosigner public key must be ML-DSA-44")
	}
	return public, nil
}

func writeMTCInitCertificate(output string, der []byte) error {
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	file, err := os.CreateTemp(filepath.Dir(output), ".mtc-ca-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0644); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(encoded); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Link(file.Name(), output)
}

func readMTCInitFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, mtcInitInputLimit+1))
	if err != nil || len(data) == 0 || len(data) > mtcInitInputLimit {
		return nil, errors.New("MTC init input is empty or exceeds its limit")
	}
	return data, nil
}

func createMTCIntermediate(root *x509.Certificate, rootSigner crypto.Signer,
	public *mldsa.PublicKey, caID []byte, firstLog, lastLog uint16,
	maxEntries uint64, encodedPrefixes []byte, prefixes []string,
	notBefore, notAfter time.Time,
) ([]byte, error) {
	if root == nil || rootSigner == nil || public == nil ||
		keyutil.Equal(root.PublicKey, public) ||
		root.CheckSignatureFrom(root) != nil ||
		keyutil.VerifyPair(root.PublicKey, rootSigner) != nil ||
		!root.IsCA || !root.BasicConstraintsValid ||
		root.KeyUsage&x509.KeyUsageCertSign == 0 ||
		len(root.SubjectKeyId) == 0 ||
		root.MaxPathLenZero ||
		notBefore.Before(root.NotBefore) || notAfter.After(root.NotAfter) ||
		!notAfter.After(notBefore) {
		return nil, errors.New("root cannot sign the requested MTC intermediate")
	}
	name, err := certificate.IssuerName(caID)
	if err != nil {
		return nil, err
	}
	capability, err := certificate.EncodeMTCACapabilityRange(firstLog, lastLog, maxEntries)
	if err != nil {
		return nil, err
	}
	serialBytes := make([]byte, 16)
	if _, err := rand.Read(serialBytes); err != nil {
		return nil, err
	}
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		RawSubject:            name,
		SubjectKeyId:          append([]byte(nil), caID...),
		AuthorityKeyId:        append([]byte(nil), root.SubjectKeyId...),
		NotBefore:             notBefore.UTC(),
		NotAfter:              notAfter.UTC(),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{
			{
				Id:       mtc.CertificationAuthoritySHA256OID(),
				Critical: true,
				Value:    capability,
			},
			{
				Id:    transport.C2SPPrefixURLObjectID(),
				Value: encodedPrefixes,
			},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, public,
		rootSigner)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issuer, err := certificate.ValidateConfiguredMTCIssuerRange(der, caID,
		public, firstLog, lastLog, maxEntries, roots, notBefore)
	if err != nil {
		return nil, err
	}
	for _, prefix := range prefixes {
		if !transport.HasC2SPPrefixURL(issuer, prefix) {
			return nil, errors.New("MTC CA C2SP prefix verification failed")
		}
	}
	return der, nil
}
