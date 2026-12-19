// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// KEMCertificateLifecycle creates a fresh ACME PoP order. A renewal reuses
// the certificate key; a rekey proves and issues a different ML-KEM key.
// The account JWS key is independent from either certificate key.
func KEMCertificateLifecycle(ctx *cli.Context, operation, certPath,
	keyPath, certOutput, keyOutput string,
) error {
	if ctx == nil || ctx.NArg() != 2 ||
		(operation != "renew" && operation != "rekey") ||
		ctx.Bool("offline") || ctx.Bool("daemon") || ctx.String("kms") != "" ||
		ctx.String("token") != "" || ctx.String("private-key") != "" ||
		ctx.IsSet("mtls") || ctx.IsSet("exec") || ctx.IsSet("pid") ||
		ctx.IsSet("pid-file") || ctx.IsSet("signal") ||
		ctx.IsSet("expires-in") || ctx.IsSet("renew-period") ||
		ctx.IsSet("rekey-period") {
		return errors.New("ML-KEM renew/rekey requires a single online ACME PoP order with a local key")
	}
	endpoint := ctx.String("acme")
	accountPath := ctx.String("acme-account-file")
	accountPasswordPath := ctx.String("acme-account-password-file")
	keyPasswordPath := ctx.String("password-file")
	caRootPath := ctx.String("ca-root")
	if endpoint == "" || accountPath == "" || keyPasswordPath == "" ||
		caRootPath == "" || certOutput == "" ||
		operation == "rekey" && keyOutput == "" ||
		sameKEMPath(certOutput, certPath) ||
		sameKEMPath(certPath, keyPath) ||
		sameKEMPath(certPath, accountPath) ||
		sameKEMPath(keyPath, accountPath) ||
		sameKEMPath(keyPasswordPath, keyPath) ||
		sameKEMPath(keyPasswordPath, accountPath) ||
		sameKEMPath(certOutput, accountPath) ||
		sameKEMPath(certOutput, keyPath) ||
		sameKEMPath(certOutput, keyPasswordPath) ||
		sameKEMPath(certOutput, caRootPath) ||
		ctx.String("root") != "" && sameKEMPath(certOutput, ctx.String("root")) ||
		operation == "rekey" && (sameKEMPath(certOutput, keyOutput) ||
			sameKEMPath(keyOutput, keyPath) ||
			sameKEMPath(keyOutput, accountPath) ||
			sameKEMPath(keyOutput, certPath) ||
			sameKEMPath(keyOutput, keyPasswordPath) ||
			sameKEMPath(keyOutput, caRootPath) ||
			ctx.String("root") != "" && sameKEMPath(keyOutput, ctx.String("root"))) ||
		accountPasswordPath != "" &&
			(sameKEMPath(accountPasswordPath, accountPath) ||
				sameKEMPath(accountPasswordPath, certOutput) ||
				sameKEMPath(accountPasswordPath, keyOutput)) {
		return errors.New("ML-KEM lifecycle requires ACME, a CA root and distinct key/account paths")
	}
	if ctx.Bool("standalone") && ctx.String("webroot") != "" {
		return errors.New("ML-KEM lifecycle cannot combine standalone and webroot challenges")
	}
	if !ctx.Bool("standalone") && ctx.String("webroot") == "" {
		if err := ctx.Set("standalone", "true"); err != nil {
			return err
		}
	}
	outputPaths := []string{certOutput}
	if operation == "rekey" {
		outputPaths = append(outputPaths, keyOutput)
	}
	for _, path := range outputPaths {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("ML-KEM lifecycle needs new output paths: %w", os.ErrExist)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	chain, err := readKEMCertificateBundle(certPath)
	if err != nil {
		return err
	}
	old := chain[0]
	oldPublic, err := mlkem.ParseSPKI(old.RawSubjectPublicKeyInfo)
	if err != nil {
		return errors.New("certificate does not contain an ML-KEM subject key")
	}
	password, err := utils.ReadPasswordFromFile(keyPasswordPath)
	if err != nil {
		return err
	}
	defer clear(password[:cap(password)])
	parsed, err := pemutil.Read(keyPath, pemutil.WithPassword(password))
	if err != nil {
		return fmt.Errorf("open ML-KEM certificate key: %w", err)
	}
	oldKey, ok := parsed.(*mlkem.PrivateKey)
	if !ok || oldKey.Profile() != oldPublic.Profile() {
		if ok {
			oldKey.Destroy()
		}
		return errors.New("ML-KEM certificate key has another profile")
	}
	defer oldKey.Destroy()
	actualPublic, err := oldKey.PublicKey()
	if err != nil {
		return err
	}
	actualSPKI, err := mlkem.MarshalSPKI(actualPublic)
	if err != nil || !bytes.Equal(actualSPKI, old.RawSubjectPublicKeyInfo) {
		return errors.New("ML-KEM certificate and private key do not match")
	}
	var selectedKey *mlkem.PrivateKey
	if operation == "renew" {
		selectedKey = oldKey
	} else {
		selectedKey, err = mlkem.Generate(oldKey.Profile())
		if err != nil {
			return err
		}
		defer selectedKey.Destroy()
	}
	publicKey, err := selectedKey.PublicKey()
	if err != nil {
		return err
	}
	spki, err := mlkem.MarshalSPKI(publicKey)
	if err != nil {
		return err
	}
	if operation == "rekey" && bytes.Equal(spki, old.RawSubjectPublicKeyInfo) {
		return errors.New("ML-KEM rekey generated the existing subject key")
	}
	var options []ca.ClientOption
	if root := ctx.String("root"); root != "" {
		options = append(options, ca.WithRootFile(root))
	}
	client, err := OpenKEMACMEAccount(endpoint, accountPath,
		accountPasswordPath, options...)
	if err != nil {
		return err
	}
	directory, err := client.GetDirectory()
	if err != nil || directory == nil {
		return errors.New("ACME directory is unavailable")
	}
	var replacesID string
	if directory.RenewalInfo != "" {
		replacesID, err = acme.ARIIdentifier(old)
		if err != nil {
			return fmt.Errorf("ML-KEM certificate has no ARI identifier: %w", err)
		}
		if time.Now().Before(old.NotAfter) {
			info, err := client.GetRenewalInfo(context.Background(), old)
			if err := ShowManualRenewalInformation(ctx.App.Writer, info, err); err != nil {
				return fmt.Errorf("display ACME renewal information: %w", err)
			}
		}
	}
	payload, err := kemLifecycleOrderPayload(old, spki, replacesID)
	if err != nil {
		return err
	}
	order, err := client.NewOrder(payload)
	if err != nil {
		return err
	}
	if err := verifyKEMOrderReplacement(order, replacesID); err != nil {
		return err
	}
	if err := authorizeKEMOrder(ctx, client, order, selectedKey, payload); err != nil {
		return err
	}
	ready, err := client.GetOrder(order.ID)
	if err != nil || ready.Status != acme.StatusReady {
		return errors.New("ML-KEM lifecycle order is not ready")
	}
	if err := verifyKEMOrderReplacement(ready, replacesID); err != nil {
		return err
	}
	if err := client.FinalizePoPOrder(order.FinalizeURL); err != nil {
		return err
	}
	issued, err := client.GetOrder(order.ID)
	if err != nil || issued.Status != acme.StatusValid ||
		issued.CertificateURL == "" {
		return errors.New("ML-KEM lifecycle order did not issue a certificate")
	}
	if err := verifyKEMOrderReplacement(issued, replacesID); err != nil {
		return err
	}
	leaf, issuers, err := client.GetCertificate(issued.CertificateURL)
	if err != nil || leaf == nil {
		return errors.New("ML-KEM lifecycle certificate is unavailable")
	}
	if err := verifyKEMLifecycleCertificate(old, leaf, issuers, spki,
		caRootPath); err != nil {
		return err
	}
	if operation == "rekey" {
		block, err := pemutil.Serialize(selectedKey,
			pemutil.WithPassword(password))
		if err != nil || block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
			return errors.New("ML-KEM rekey output encryption failed")
		}
		if err := writeEncryptedKEMKey(keyOutput, block); err != nil {
			return err
		}
	}
	if err := writeKEMCertificateExclusive(certOutput,
		append([]*x509.Certificate{leaf}, issuers...)); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", certOutput)
	if operation == "rekey" {
		ui.PrintSelected("Private Key", keyOutput)
	}
	return nil
}

func kemLifecycleOrderPayload(old *x509.Certificate, spki []byte,
	replacesID string,
) ([]byte, error) {
	if old == nil || len(spki) == 0 {
		return nil, errors.New("ML-KEM lifecycle identity is missing")
	}
	if len(old.EmailAddresses) != 0 || len(old.URIs) != 0 {
		return nil, errors.New("ML-KEM ACME lifecycle cannot preserve non-DNS/IP SANs")
	}
	request := acmeapi.NewOrderRequest{
		PopKey: base64.RawURLEncoding.EncodeToString(spki),
	}
	if replacesID != "" {
		request.Replaces = &replacesID
	}
	for _, name := range old.DNSNames {
		if strings.Contains(name, "*") || name == "" {
			return nil, errors.New("ML-KEM lifecycle DNS name is unsupported")
		}
		request.Identifiers = append(request.Identifiers,
			acme.Identifier{Type: acme.DNS, Value: name})
	}
	for _, address := range old.IPAddresses {
		if address == nil {
			return nil, errors.New("ML-KEM lifecycle IP address is invalid")
		}
		request.Identifiers = append(request.Identifiers,
			acme.Identifier{Type: acme.IP, Value: address.String()})
	}
	if len(request.Identifiers) == 0 {
		return nil, errors.New("ML-KEM lifecycle certificate has no ACME identifier")
	}
	request.Identifiers = append(request.Identifiers,
		acme.Identifier{Type: acme.PoP})
	return json.Marshal(request)
}

func verifyKEMOrderReplacement(order *acme.Order, expected string) error {
	if order == nil || order.Replaces != expected {
		return errors.New("ML-KEM ACME order replacement differs from request")
	}
	return nil
}

func verifyKEMLifecycleCertificate(old, leaf *x509.Certificate,
	issuers []*x509.Certificate, expectedSPKI []byte, rootPath string,
) error {
	if old == nil || leaf == nil || len(issuers) == 0 ||
		leaf.SerialNumber.Cmp(old.SerialNumber) == 0 ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, expectedSPKI) ||
		leaf.KeyUsage != x509.KeyUsageKeyEncipherment ||
		leaf.Subject.String() != old.Subject.String() ||
		!slices.Equal(leaf.DNSNames, old.DNSNames) ||
		!equalKEMIPs(leaf.IPAddresses, old.IPAddresses) {
		return errors.New("issued ML-KEM certificate changed identity, key or usage")
	}
	rootPEM, err := os.ReadFile(rootPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return errors.New("ML-KEM CA root is invalid")
	}
	intermediates := x509.NewCertPool()
	for _, issuer := range issuers {
		intermediates.AddCert(issuer)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

func equalKEMIPs(left, right []net.IP) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if !left[index].Equal(right[index]) {
			return false
		}
	}
	return true
}
