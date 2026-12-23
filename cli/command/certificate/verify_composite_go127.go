//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

const maxCompositeRootFiles = 32

// CRLs contain revocation entries and are not TLS Certificate messages.
// Preserve their existing DER ceiling; an explicit CLI limit can lower it.
func compositeCRLLimit(ctx *cli.Context, inputLimit int64) int64 {
	limit := int64(composite.MaxCompositeCRLDERBytes)
	if ctx != nil && ctx.GlobalIsSet("composite-max-bytes") && inputLimit < limit {
		return inputLimit
	}
	return limit
}

func verifyCompositeIfSelected(ctx *cli.Context, cert *x509.Certificate, chainDER [][]byte) (bool, error) {
	if cert == nil {
		return false, nil
	}
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return true, err
	}
	if kemSubject(cert.RawSubjectPublicKeyInfo) {
		return true, verifyKEMCertificate(ctx, cert, chainDER, maxBytes)
	}
	_, selected, err := compositeProfileFromSPKI(cert.RawSubjectPublicKeyInfo, maxBytes)
	if err != nil {
		return true, err
	}
	selected = selected || composite.HasRFC10073CertificateSignature(cert.Raw)
	hasSLH := certificateHasSLH(cert.Raw)
	for _, der := range chainDER {
		parent, e := x509.ParseCertificate(der)
		if e != nil {
			return true, composite.ErrChain
		}
		selected = selected || certificateHasComposite(parent)
		hasSLH = hasSLH || certificateHasSLH(der)
	}
	if !selected {
		return false, nil
	}
	if hasSLH {
		bound, e := utils.SLHMaxBytes(ctx)
		if e != nil {
			return true, e
		}
		maxBytes = min(maxBytes, bound)
	}
	limits := utils.CompositeDERLimits(maxBytes)
	parsed, err := composite.ParseMixedCertificate(cert.Raw, limits)
	if err != nil || !bytes.Equal(parsed.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
		return true, composite.ErrProfile
	}
	cert = parsed
	if err := composite.CheckTransportChain(append([][]byte{cert.Raw}, chainDER...)); err != nil {
		return true, err
	}
	for _, der := range chainDER {
		if len(der) > limits.MaxBytes {
			return true, composite.ErrChain
		}
	}
	if ctx.Bool("verify-ocsp") || ctx.String("ocsp-endpoint") != "" || ctx.String("issuing-ca") != "" {
		return true, errors.New("composite OCSP verification is unavailable")
	}
	if ctx.String("roots") == "" {
		return true, errors.New("composite verification requires --roots")
	}
	if (ctx.String("crl-file") != "" || ctx.String("crl-endpoint") != "") && !ctx.Bool("verify-crl") {
		return true, errors.New("--crl-file requires --verify-crl")
	}
	if ctx.String("crl-file") != "" && ctx.String("crl-endpoint") != "" {
		return true, errors.New("--crl-file and --crl-endpoint are mutually exclusive")
	}
	if ctx.Bool("verify-crl") && ctx.Bool("insecure") {
		return true, errors.New("composite CRL verification cannot skip the signature")
	}
	roots, err := readCompositeRoots(ctx.String("roots"), maxBytes)
	if err != nil {
		return true, err
	}
	var crlDER []byte
	purposes := []x509.ExtKeyUsage{
		x509.ExtKeyUsageServerAuth,
		x509.ExtKeyUsageClientAuth,
		x509.ExtKeyUsageCodeSigning,
		x509.ExtKeyUsageEmailProtection,
		x509.ExtKeyUsageTimeStamping,
		x509.ExtKeyUsageOCSPSigning,
		x509.ExtKeyUsageIPSECEndSystem,
		x509.ExtKeyUsageIPSECTunnel,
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
		if len(path)+1 > composite.MaxTransportCertificates {
			return true, errors.New("composite certificate path is too long")
		}
		options := composite.ChainOptions{
			Time:            time.Now(),
			DERLimits:       limits,
			MaxCertificates: len(path) + 1,
			MaxCRLs:         1,
			MaxPolicyWork:   10000,
			MaxNameWork:     10000,
		}
		for _, purpose := range purposes {
			options.Purpose = purpose
			_, err = composite.VerifyMixedChainWithoutRevocation(rootDER, path, options)
			if err == nil && ctx.String("host") != "" {
				err = cert.VerifyHostname(ctx.String("host"))
			}
			if err == nil && ctx.Bool("verify-crl") {
				// The certificate's distribution point is usable only after
				// establishing issuer trust and the requested hostname.
				bound := compositeCRLLimit(ctx, maxBytes)
				if hasSLH && ctx.GlobalIsSet("slh-max-bytes") {
					bound = min(bound, maxBytes)
				}
				if crlDER == nil {
					crlDER, err = readCompositeLeafCRL(ctx, cert, bound)
					if err != nil {
						return true, err
					}
				}
				withCRL := options
				withCRL.DERLimits.MaxBytes = int(bound)
				_, err = composite.VerifyMixedChainWithLeafCRL(rootDER, path, crlDER, withCRL)
			}
			if err == nil {
				if ctx.Bool("verbose") {
					fmt.Println("composite certificate validated against roots")
					if ctx.Bool("verify-crl") {
						fmt.Println("leaf not revoked in the supplied complete direct CRL")
					}
				}
				return true, nil
			}
		}
	}
	return true, fmt.Errorf("failed to verify composite certificate: %w", composite.ErrChain)
}

func readCompositeRoots(spec string, maxBytes int64) ([][]byte, error) {
	var paths []string
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, errors.New("empty composite root path")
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
			entries, readErr := directory.ReadDir(maxCompositeRootFiles + 1)
			closeErr := directory.Close()
			if readErr != nil && readErr != io.EOF || closeErr != nil {
				return nil, errors.Join(readErr, closeErr)
			}
			if len(entries) > maxCompositeRootFiles {
				return nil, errors.New("too many composite root files")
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
	if len(paths) == 0 || len(paths) > maxCompositeRootFiles {
		return nil, errors.New("invalid number of composite root files")
	}
	var roots [][]byte
	for _, path := range paths {
		content, err := readCompositeLimited(path, maxBytes)
		if err != nil {
			return nil, err
		}
		for len(content) > 0 {
			block, rest := pem.Decode(content)
			if block == nil {
				return nil, fmt.Errorf("invalid PEM in composite root file %q", path)
			}
			content = rest
			if block.Type != "CERTIFICATE" {
				continue
			}
			if composite.ValidateMixedTrustAnchor(block.Bytes, time.Now(), utils.CompositeDERLimits(maxBytes)) != nil {
				return nil, fmt.Errorf("invalid composite root in %q", path)
			}
			roots = append(roots, block.Bytes)
			if len(roots) > maxCompositeRootFiles {
				return nil, errors.New("too many composite trust anchors")
			}
		}
	}
	if len(roots) == 0 {
		return nil, errors.New("no composite trust anchors found")
	}
	return roots, nil
}

func readCompositeLimited(path string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > maxBytes {
		return nil, errors.New("composite input exceeds the configured input limit")
	}
	return content, nil
}

func readCompositeLeafCRL(ctx *cli.Context, cert *x509.Certificate, maxBytes int64) ([]byte, error) {
	if file := ctx.String("crl-file"); file != "" {
		return readCompositeLimited(file, maxBytes)
	}
	endpoint := ctx.String("crl-endpoint")
	if endpoint == "" && len(cert.CRLDistributionPoints) > 0 {
		endpoint = cert.CRLDistributionPoints[0]
	}
	if endpoint == "" {
		return nil, errors.New("composite leaf CRL endpoint is required")
	}
	if !strings.HasPrefix(endpoint, "https://") && !strings.HasPrefix(endpoint, "http://") {
		return nil, errors.New("composite CRL endpoint must use HTTP or HTTPS")
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("composite CRL endpoint returned %d", response.StatusCode)
	}
	derLimit := maxBytes
	content, err := io.ReadAll(io.LimitReader(response.Body, derLimit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > derLimit {
		return nil, errors.New("composite CRL exceeds DER limit")
	}
	return content, nil
}
