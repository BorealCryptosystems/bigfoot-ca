// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

const maxSLHRootFiles = 32

func hasRFC9909OID(oid asn1.ObjectIdentifier) bool {
	_, err := slhdsa.ProfileByOID(oid)
	return err == nil
}

func certificateHasSLH(der []byte) bool {
	var envelope struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &envelope)
	if err == nil && len(rest) == 0 && hasRFC9909OID(envelope.Algorithm.Algorithm) {
		return true
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	rest, err = asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	return err == nil && len(rest) == 0 && hasRFC9909OID(spki.Algorithm.Algorithm)
}

func verifySLHIfSelected(ctx *cli.Context, cert *x509.Certificate,
	chainDER [][]byte,
) (bool, error) {
	if cert == nil {
		return false, nil
	}
	selected := certificateHasSLH(cert.Raw)
	if !selected {
		for _, der := range chainDER {
			if certificateHasSLH(der) {
				selected = true
				break
			}
		}
	}
	if !selected {
		return false, nil
	}
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return true, err
	}
	limits := utils.SLHDERLimits(maxBytes)
	if ctx.Bool("verify-ocsp") {
		return true, errors.New("SLH OCSP verification is unavailable")
	}
	if ctx.String("roots") == "" {
		return true, errors.New("SLH verification requires --roots")
	}
	if ctx.String("crl-file") != "" && !ctx.Bool("verify-crl") {
		return true, errors.New("--crl-file requires --verify-crl")
	}
	if ctx.String("crl-file") != "" && ctx.String("crl-endpoint") != "" {
		return true, errors.New("--crl-file and --crl-endpoint are mutually exclusive")
	}
	if ctx.Bool("verify-crl") && ctx.Bool("insecure") {
		return true, errors.New("SLH CRL verification cannot skip the signature")
	}
	roots, err := readProfileRoots(ctx.String("roots"), maxBytes)
	if err != nil {
		return true, err
	}
	var crlDER []byte
	if ctx.Bool("verify-crl") {
		crlDER, err = readSLHLeafCRL(ctx, cert, maxBytes)
		if err != nil {
			return true, err
		}
	}
	purposes := []x509.ExtKeyUsage{
		x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth,
		x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection,
		x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning,
		x509.ExtKeyUsageIPSECEndSystem, x509.ExtKeyUsageIPSECTunnel,
		x509.ExtKeyUsageIPSECUser,
		x509.ExtKeyUsageMicrosoftServerGatedCrypto,
		x509.ExtKeyUsageNetscapeServerGatedCrypto,
		x509.ExtKeyUsageMicrosoftCommercialCodeSigning,
		x509.ExtKeyUsageMicrosoftKernelCodeSigning,
	}
	if ctx.String("host") != "" {
		purposes = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	for _, rootDER := range roots {
		path := make([][]byte, 0, len(chainDER)+1)
		for i := len(chainDER) - 1; i >= 0; i-- {
			if i == len(chainDER)-1 && bytes.Equal(chainDER[i], rootDER) {
				continue
			}
			path = append(path, chainDER[i])
		}
		path = append(path, cert.Raw)
		if len(path)+1 > 33 {
			return true, errors.New("SLH certificate path is too long")
		}
		options := composite.ChainOptions{
			Time: time.Now(), DERLimits: limits,
			MaxCertificates: len(path) + 1, MaxCRLs: 1,
			MaxPolicyWork: 10000, MaxNameWork: 10000,
		}
		for _, purpose := range purposes {
			options.Purpose = purpose
			if ctx.Bool("verify-crl") {
				_, err = composite.VerifySLHChainWithLeafCRL(rootDER, path, crlDER, options)
			} else {
				_, err = composite.VerifySLHChainWithoutRevocation(rootDER, path, options)
			}
			if err == nil && ctx.String("host") != "" {
				err = cert.VerifyHostname(ctx.String("host"))
			}
			if err == nil {
				if ctx.Bool("verbose") {
					fmt.Println("SLH certificate validated against roots")
				}
				return true, nil
			}
		}
	}
	return true, fmt.Errorf("failed to verify SLH certificate: %w", composite.ErrSLHPath)
}

func readProfileRoots(spec string, maxBytes int64) ([][]byte, error) {
	var paths []string
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, errors.New("empty profile root path")
		}
		info, err := os.Stat(item)
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			directory, err := os.Open(item)
			if err != nil {
				return nil, err
			}
			entries, readErr := directory.ReadDir(maxSLHRootFiles + 1)
			closeErr := directory.Close()
			if readErr != nil && readErr != io.EOF || closeErr != nil {
				return nil, errors.Join(readErr, closeErr)
			}
			if len(entries) > maxSLHRootFiles {
				return nil, errors.New("too many profile root files")
			}
			for _, entry := range entries {
				if !entry.IsDir() {
					paths = append(paths, filepath.Join(item, entry.Name()))
				}
			}
		} else {
			paths = append(paths, item)
		}
	}
	if len(paths) == 0 || len(paths) > maxSLHRootFiles {
		return nil, errors.New("invalid number of profile root files")
	}
	var roots [][]byte
	for _, path := range paths {
		content, err := readSLHLimited(path, maxBytes)
		if err != nil {
			return nil, err
		}
		for len(content) > 0 {
			block, rest := pem.Decode(content)
			if block == nil {
				return nil, fmt.Errorf("invalid PEM in profile root file %q", path)
			}
			content = bytes.TrimSpace(rest)
			if block.Type != "CERTIFICATE" {
				continue
			}
			roots = append(roots, block.Bytes)
			if len(roots) > maxSLHRootFiles {
				return nil, errors.New("too many profile trust anchors")
			}
		}
	}
	if len(roots) == 0 {
		return nil, errors.New("no profile trust anchors found")
	}
	return roots, nil
}

func readSLHLimited(path string, maxBytes int64) ([]byte, error) {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || opened.Size() > maxBytes {
		return nil, errors.Join(errors.New("SLH input exceeds the configured limit"),
			file.Close())
	}
	content, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if int64(len(content)) > maxBytes {
		return nil, errors.Join(
			errors.New("SLH input exceeds the configured input limit"),
			file.Close())
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return content, nil
}

func readSLHLeafCRL(ctx *cli.Context, cert *x509.Certificate, maxBytes int64) ([]byte, error) {
	if file := ctx.String("crl-file"); file != "" {
		return readSLHLimited(file, maxBytes)
	}
	endpoint := ctx.String("crl-endpoint")
	if endpoint == "" && len(cert.CRLDistributionPoints) > 0 {
		endpoint = cert.CRLDistributionPoints[0]
	}
	if endpoint == "" {
		return nil, errors.New("SLH leaf CRL endpoint is required")
	}
	if !strings.HasPrefix(endpoint, "https://") && !strings.HasPrefix(endpoint, "http://") {
		return nil, errors.New("SLH CRL endpoint must use HTTP or HTTPS")
	}
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SLH CRL endpoint returned %d", response.StatusCode)
	}
	limit := int64(utils.SLHDERLimits(maxBytes).MaxBytes)
	content, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, errors.New("SLH CRL exceeds DER limit")
	}
	return content, nil
}
