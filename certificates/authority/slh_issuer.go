// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// readSLHCertificateBundle reads only a bounded certificate bundle. The
// selected issuer profile is checked separately from every path signature.
func readSLHCertificateBundle(path string) ([][]byte, error) {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() ||
		opened.Size() > config.MaxConfigurationFileSize {
		return nil, errors.New("SLH certificate bundle changed or exceeds the configured limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, config.MaxConfigurationFileSize+1))
	if err != nil || len(data) == 0 || len(data) > config.MaxConfigurationFileSize {
		return nil, errors.New("SLH certificate bundle size is invalid")
	}
	if data[0] == 0x30 {
		return [][]byte{data}, nil
	}
	remaining := bytes.TrimSpace(data)
	var certificates [][]byte
	for len(remaining) != 0 {
		if len(certificates) >= maxCompositeIssuerCertificates ||
			!bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("SLH certificate bundle is invalid")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" ||
			len(block.Headers) != 0 || len(block.Bytes) == 0 {
			return nil, errors.New("SLH certificate PEM block is invalid")
		}
		certificates = append(certificates, block.Bytes)
		remaining = bytes.TrimSpace(rest)
	}
	if len(certificates) == 0 {
		return nil, errors.New("SLH certificate bundle is empty")
	}
	return certificates, nil
}

// loadSLHIssuer binds one configured SLH signing key to a fully checked path
// ending at one configured root. A provider without that capability fails at
// CreateSignerForPublicKey; no local or classical fallback is attempted.
func (a *Authority) loadSLHIssuer(profileName string) (
	[]casapi.X509Certificate, crypto.Signer, error,
) {
	if a == nil || a.config == nil || a.keyManager == nil ||
		a.config.IntermediateCert == "" || a.config.IntermediateKey == "" ||
		len(a.config.Root) == 0 {
		return nil, nil, errors.New("SLH issuer configuration is incomplete")
	}
	if _, err := configuredTokenIssuerManager(a.config.KMS, a.keyManager); err != nil {
		return nil, nil, err
	}
	encoded, err := readSLHCertificateBundle(a.config.IntermediateCert)
	if err != nil {
		return nil, nil, err
	}
	if len(encoded) > maxCompositeIssuerCertificates {
		return nil, nil, errors.New("SLH issuer chain is too long")
	}
	issuer, err := composite.ParseSLHCertificate(encoded[0], issuerDERLimits)
	if err != nil {
		return nil, nil, errors.New("configured issuer certificate is not SLH")
	}
	publicValue, err := issuer.SubjectPublicKey()
	public, ok := publicValue.(*slhdsa.PublicKey)
	if err != nil || !ok || public == nil || public.Profile().String() != profileName {
		return nil, nil, errors.New("SLH issuer key does not match configured profile")
	}
	path := make([][]byte, len(encoded))
	for i := range encoded {
		path[i] = encoded[len(encoded)-1-i]
	}
	options := composite.ChainOptions{
		Time:            time.Now().UTC(),
		Purpose:         x509.ExtKeyUsageAny,
		DERLimits:       issuerDERLimits,
		MaxCertificates: maxCompositeIssuerCertificates + 1,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	trusted := false
	for _, rootPath := range a.config.Root {
		roots, err := readSLHCertificateBundle(rootPath)
		if err != nil {
			return nil, nil, err
		}
		for _, rootDER := range roots {
			candidate := path
			if bytes.Equal(rootDER, path[0]) {
				candidate = path[1:]
			}
			if _, err := composite.VerifySLHIssuerChain(rootDER,
				candidate, options); err == nil {
				trusted = true
				break
			}
		}
		if trusted {
			break
		}
	}
	if !trusted {
		return nil, nil, errors.New("SLH issuer has no valid configured root")
	}
	manager, wrapped := issuerUnderlyingManager(a.keyManager)
	signer, err := kms.CreateSignerForPublicKey(manager,
		&kmsapi.CreateSignerRequest{
			SigningKey: a.config.IntermediateKey,
			Password:   a.password,
		}, public)
	if err != nil {
		return nil, nil, err
	}
	if wrapped {
		signer = &instrumentedKMSSigner{Signer: signer, meter: a.meter}
	}
	chain := make([]casapi.X509Certificate, 0, len(encoded))
	for _, certificateDER := range encoded {
		if certificate, err := casapi.ParseSLHCertificate(certificateDER,
			issuerDERLimits); err == nil {
			chain = append(chain, certificate)
			continue
		}
		certificate, err := casapi.ParseClassicCertificate(certificateDER)
		if err != nil {
			return nil, nil, errors.New("SLH issuer bundle contains an unsupported certificate")
		}
		chain = append(chain, certificate)
	}
	return chain, signer, nil
}
