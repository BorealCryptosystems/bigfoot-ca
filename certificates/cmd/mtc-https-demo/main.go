// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// mtc-https-demo serves one static page with a Bigfoot-issued MTC identity.
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/demohttps"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

const (
	maxPolicyBytes     int64 = 256 << 10
	maxBundleBytes     int64 = 1 << 20
	maxPrivateKeyBytes int64 = 64 << 10
	maxHTMLBytes       int64 = 1 << 20
	shutdownWait             = 5 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "mtc-https-demo:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("mtc-https-demo", flag.ContinueOnError)
	listen := flags.String("listen", "", "explicit TCP listen address")
	domain := flags.String("domain", "", "DNS name covered by the MTC certificate")
	standalonePath := flags.String("standalone-certificate", "", "standalone MTC PEM bundle")
	relativePath := flags.String("landmark-certificate", "", "landmark-relative MTC PEM bundle")
	landmarkNumber := flags.Uint64("landmark-number", 0, "authenticated landmark number")
	keyPath := flags.String("private-key", "", "PEM server private key")
	policyPath := flags.String("trust-policy", "", "independent MTC trust policy JSON")
	policyLimit := flags.Int64("max-policy-bytes", maxPolicyBytes, "maximum trust policy bytes")
	bundleLimit := flags.Int64("max-bundle-bytes", maxBundleBytes, "maximum MTC PEM bundle bytes")
	public := flags.Bool("public", false, "validate both MTC forms with public v2 policy, CRL and C2SP views")
	stateConfig := flags.String("trust-state-config", "", "existing public policy state file")
	stateAnchor := flags.String("trust-state-anchor", "", "existing independent antirollback state file")
	distributionTimeout := flags.Duration("distribution-timeout", 0, "bounded public distribution operation")
	maxCheckpointAge := flags.Duration("max-checkpoint-age", 0, "maximum checkpoint signature age")
	maxFutureSkew := flags.Duration("max-future-skew", -1, "maximum future checkpoint skew")
	maxCheckpointBytes := flags.Int64("max-checkpoint-bytes", 0, "maximum decoded checkpoint bytes")
	maxLandmarkBytes := flags.Int64("max-landmark-bytes", 0, "maximum decoded landmark bytes")
	maxActiveLandmarks := flags.Int("max-active-landmarks", 0, "maximum active landmarks")
	maxTileRequests := flags.Int("max-tile-requests", 0, "maximum tile requests")
	maxEntryBundleBytes := flags.Int64("max-entry-bundle-bytes", 256*(65535+2), "maximum decoded C2SP entry bundle bytes")
	htmlPath := flags.String("html", "", "static HTML page")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *listen == "" || *domain == "" ||
		*standalonePath == "" || *relativePath == "" || *landmarkNumber == 0 ||
		*keyPath == "" || *policyPath == "" ||
		*htmlPath == "" {
		return errors.New("--listen, --domain, --standalone-certificate, --landmark-certificate, --landmark-number, --private-key, --trust-policy and --html are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if *policyLimit <= 0 || *policyLimit >= math.MaxInt ||
		*bundleLimit <= 0 || *bundleLimit >= math.MaxInt {
		return errors.New("invalid MTC input size limit")
	}
	policyData, err := readBounded(*policyPath, *policyLimit)
	if err != nil {
		return fmt.Errorf("read trust policy: %w", err)
	}
	var trust certificate.Trust
	if *public {
		_, trust, err = transport.DecodePublicTrustPolicyV2(policyData,
			time.Now().UTC(), int(*policyLimit))
	} else {
		trust, err = transport.DecodeTrustPolicy(policyData,
			time.Now().UTC(), int(*policyLimit))
	}
	if err != nil || trust.DNSName != *domain ||
		trust.Purpose != x509.ExtKeyUsageServerAuth {
		return errors.New("trust policy does not authorize this server identity")
	}
	relativeID, err := certificate.LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, *landmarkNumber)
	if err != nil {
		return fmt.Errorf("landmark trust anchor ID: %w", err)
	}
	standaloneBundle, err := readBounded(*standalonePath, *bundleLimit)
	if err != nil {
		return fmt.Errorf("read standalone MTC certificate: %w", err)
	}
	standalonePEM, standaloneGroups, err := decodeBundle(
		standaloneBundle, trust, trust.CAID)
	if err != nil {
		return err
	}
	relativeBundle, err := readBounded(*relativePath, *bundleLimit)
	if err != nil {
		return fmt.Errorf("read landmark-relative MTC certificate: %w", err)
	}
	relativePEM, relativeGroups, err := decodeBundle(relativeBundle,
		trust, relativeID)
	if err != nil {
		return err
	}
	if *public {
		trust, err = verifyPublicDemo(ctx, demoPublicOptions{
			StateConfig: *stateConfig, StateAnchor: *stateAnchor,
			MaxPolicyBytes:      *policyLimit,
			Timeout:             *distributionTimeout,
			MaxCheckpointAge:    *maxCheckpointAge,
			MaxFutureSkew:       *maxFutureSkew,
			MaxCheckpointBytes:  *maxCheckpointBytes,
			MaxLandmarkBytes:    *maxLandmarkBytes,
			MaxActiveLandmarks:  *maxActiveLandmarks,
			MaxTileRequests:     *maxTileRequests,
			MaxEntryBundleBytes: *maxEntryBundleBytes,
		}, policyData, trust, standalonePEM, relativePEM,
			relativeID, relativeGroups)
		if err != nil {
			return fmt.Errorf("verify public MTC identity: %w", err)
		}
	}
	keyPEM, err := readBoundedRegular(*keyPath, maxPrivateKeyBytes, true)
	if err != nil {
		return fmt.Errorf("read private key: %w", err)
	}
	if err := checkPrivateKeyPEM(keyPEM); err != nil {
		clear(keyPEM)
		return err
	}
	standalone, err := mtctls.X509KeyPair(standalonePEM, keyPEM)
	if err != nil {
		clear(keyPEM)
		return fmt.Errorf("standalone MTC certificate and key do not match: %w", err)
	}
	standalone.TrustAnchorID = bytes.Clone(trust.CAID)
	standalone.TrustAnchorGroupPatterns = standaloneGroups
	relative, err := mtctls.X509KeyPair(relativePEM, keyPEM)
	clear(keyPEM)
	if err != nil {
		return fmt.Errorf("landmark MTC certificate and key do not match: %w", err)
	}
	relative.TrustAnchorID = bytes.Clone(relativeID)
	relative.TrustAnchorGroupPatterns = relativeGroups
	page, err := readBounded(*htmlPath, maxHTMLBytes)
	if err != nil {
		return fmt.Errorf("read HTML page: %w", err)
	}
	server, err := demohttps.NewBoth(*domain, standalone, relative,
		*landmarkNumber, trust, page, func(metric demohttps.HandshakeMetric) {
			fmt.Fprintf(os.Stderr,
				"tlsmtc connection=%d form=%s success=%t duration_ns=%d bytes_read=%d bytes_written=%d certificate_der_bytes=%d\n",
				metric.Connection, metric.Representation, metric.Success,
				metric.Duration.Nanoseconds(), metric.BytesRead, metric.BytesWritten,
				metric.CertificateDERBytes)
		})
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	fmt.Fprintf(os.Stderr, "serving %s on %s with MTC TLS 1.3\n",
		*domain, listener.Addr())
	served := make(chan error, 1)
	go func() {
		served <- server.Serve(listener)
	}()
	select {
	case err := <-served:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownWait)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("incomplete MTC HTTPS shutdown: %w", err)
		}
		err := <-served
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func readBounded(path string, maximum int64) ([]byte, error) {
	return readBoundedRegular(path, maximum, false)
}

func readBoundedRegular(path string, maximum int64,
	privateKey bool,
) ([]byte, error) {
	file, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || privateKey && runtime.GOOS == "linux" &&
		info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("input must be a regular file; private key must be owner-only on Linux")
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		if privateKey {
			clear(data)
		}
		return nil, err
	}
	if int64(len(data)) > maximum {
		if privateKey {
			clear(data)
		}
		return nil, errors.New("file exceeds demo input limit")
	}
	return data, nil
}

func checkPrivateKeyPEM(data []byte) error {
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block != nil {
		defer clear(block.Bytes)
	}
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("private key must contain one unencrypted PEM block")
	}
	switch block.Type {
	case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
		return nil
	default:
		return errors.New("unsupported private key PEM block")
	}
}

func decodeBundle(input []byte, trust certificate.Trust,
	expectedID []byte,
) ([]byte, [][]byte, error) {
	var certificates [][]byte
	var groups [][]byte
	propertiesSeen := false
	for len(bytes.TrimSpace(input)) != 0 {
		input = bytes.TrimSpace(input)
		if !bytes.HasPrefix(input, []byte("-----BEGIN ")) {
			return nil, nil, errors.New("unexpected text in MTC certificate bundle")
		}
		block, rest := pem.Decode(input)
		if block == nil || len(block.Headers) != 0 {
			return nil, nil, errors.New("malformed MTC certificate bundle")
		}
		input = rest
		switch block.Type {
		case "CERTIFICATE PROPERTIES":
			if propertiesSeen || len(certificates) != 0 {
				return nil, nil, errors.New("MTC certificate properties must occur once, first")
			}
			anchorID, decodedGroups, err := transport.DecodeCertificateProperties(block.Bytes)
			if err != nil || !bytes.Equal(anchorID, expectedID) {
				return nil, nil, errors.New("MTC certificate properties have the wrong anchor")
			}
			groups = decodedGroups
			propertiesSeen = true
		case "CERTIFICATE":
			if len(certificates) == 0 {
				if len(block.Bytes) == 0 ||
					len(block.Bytes) > trust.Limits.MaxCertificateBytes {
					return nil, nil, errors.New("MTC leaf exceeds policy limit")
				}
			} else {
				index := len(certificates) - 1
				var expected []byte
				if index == 0 {
					expected = trust.CACertificateDER
				} else if index-1 < len(trust.IntermediateDER) {
					expected = trust.IntermediateDER[index-1]
				}
				if len(expected) == 0 || !bytes.Equal(block.Bytes, expected) {
					return nil, nil, errors.New("MTC chain differs from trust policy")
				}
			}
			certificates = append(certificates, block.Bytes)
		default:
			return nil, nil, errors.New("unexpected MTC PEM block")
		}
	}
	if len(certificates) == 0 || trust.Mode == certificate.TrustPKIX &&
		len(certificates) != 2+len(trust.IntermediateDER) {
		return nil, nil, errors.New("incomplete MTC certificate bundle")
	}
	var result []byte
	for _, der := range certificates {
		result = append(result, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		})...)
	}
	return result, groups, nil
}
