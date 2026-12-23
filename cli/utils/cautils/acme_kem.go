// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// ACMEKEMCreateCertFlow uses the same ACME account and identifier challenges
// as other certificate flows, with pop-01 as the sole ML-KEM key proof.
func ACMEKEMCreateCertFlow(ctx *cli.Context, profile mlkem.Profile,
	provisionerName string,
) error {
	if ctx == nil || !profile.Available() || ctx.NArg() != 3 || ctx.Bool("offline") ||
		ctx.IsSet("kem-enrollment") && ctx.String("kem-enrollment") != "acme-pop-01" ||
		ctx.IsSet("acme") && provisionerName != "" && !strings.HasSuffix(ctx.String("acme"), "/"+provisionerName+"/directory") ||
		ctx.String("token") != "" || ctx.String("kms") != "" ||
		ctx.Bool("no-password") || ctx.String("attestation-uri") != "" ||
		ctx.IsSet("curve") || ctx.IsSet("size") ||
		ctx.IsSet("set") || ctx.IsSet("set-file") {
		return errors.New("ML-KEM certificate requires ACME PoP-01, a local encrypted key and no CSR or template-data options")
	}
	certPath, keyPath := ctx.Args().Get(1), ctx.Args().Get(2)
	passwordPath := ctx.String("password-file")
	accountPath := ctx.String("acme-account-file")
	accountPasswordPath := ctx.String("acme-account-password-file")
	if passwordPath == "" || accountPath == "" ||
		sameKEMPath(certPath, keyPath) ||
		sameKEMPath(passwordPath, keyPath) ||
		sameKEMPath(passwordPath, certPath) ||
		sameKEMPath(accountPath, certPath) ||
		sameKEMPath(accountPath, keyPath) ||
		sameKEMPath(accountPath, passwordPath) ||
		accountPasswordPath != "" && (sameKEMPath(accountPasswordPath, accountPath) ||
			sameKEMPath(accountPasswordPath, keyPath) ||
			sameKEMPath(accountPasswordPath, certPath)) {
		return errors.New("ML-KEM certificate requires distinct certificate, key, account and password files")
	}
	for _, path := range []string{keyPath, certPath} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("ML-KEM issuance requires new certificate and key paths: %w", os.ErrExist)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	password, err := utils.ReadPasswordFromFile(passwordPath)
	if err != nil {
		return err
	}
	defer clear(password)
	if len(password) == 0 {
		return errors.New("ML-KEM key password is empty")
	}
	subject := ctx.Args().Get(0)
	aflow, err := newACMEFlow(ctx,
		withSubjectSANs(subject, ctx.StringSlice("san")),
		withProvisionerName(provisionerName))
	if err != nil {
		return err
	}
	request, dns, ips, err := createNewOrderRequest(ctx, aflow.acmeDir,
		subject, aflow.sans)
	if err != nil {
		return err
	}
	orderRequest, ok := request.(acmeapi.NewOrderRequest)
	if !ok {
		return errors.New("ACME endpoint does not support ML-KEM PoP orders")
	}
	roots, err := readKEMCertificateBundle(ctx.String("ca-root"))
	if err != nil {
		return errors.New("KEM issuance requires --ca-root with a trusted signing CA")
	}
	refFile, err := prepareOrderReference(ctx, certPath, keyPath, accountPath, passwordPath, accountPasswordPath)
	if err != nil {
		return err
	}
	key, err := mlkem.Generate(profile)
	if err != nil {
		return err
	}
	defer key.Destroy()
	publicKey, err := key.PublicKey()
	if err != nil {
		return err
	}
	spki, err := mlkem.MarshalSPKI(publicKey)
	if err != nil {
		return err
	}
	orderRequest.Identifiers = append(orderRequest.Identifiers,
		acme.Identifier{Type: acme.PoP, Value: ""})
	orderRequest.PopKey = base64.RawURLEncoding.EncodeToString(spki)
	payload, err := json.Marshal(orderRequest)
	if err != nil {
		return err
	}
	option, err := aflow.getClientTruststoreOption(ctx.IsSet("acme"))
	if err != nil {
		return err
	}
	algorithm := ctx.String("acme-account-algorithm")
	if algorithm == "" && !ctx.IsSet("acme-account-algorithm") {
		algorithm = "ES256"
	}
	client, err := OpenOrCreateKEMACMEAccount(aflow.acmeDir,
		accountPath, accountPasswordPath, algorithm,
		ctx.StringSlice("contact"), option)
	if err != nil {
		return err
	}
	block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil || block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		return errors.New("ML-KEM private key encryption failed")
	}
	if err := writeEncryptedKEMKey(keyPath, block); err != nil {
		return err
	}
	order, err := submitKEMOrder(refFile, client, aflow.acmeDir, payload)
	if err != nil {
		return err
	}
	if err := authorizeKEMOrder(ctx, client, order, key, payload); err != nil {
		return err
	}
	ready, err := client.GetOrder(order.ID)
	if err != nil {
		return err
	}
	if ready.Status != acme.StatusReady {
		return fmt.Errorf("ML-KEM order is %s, expected ready", ready.Status)
	}
	if err := client.FinalizePoPOrder(order.FinalizeURL); err != nil {
		return err
	}
	issued, err := client.GetOrder(order.ID)
	if err != nil {
		return err
	}
	if issued.Status != acme.StatusValid || issued.CertificateURL == "" {
		return errors.New("ML-KEM order did not produce a certificate")
	}
	leaf, chain, err := client.GetCertificate(issued.CertificateURL)
	if err != nil {
		return err
	}
	if err := verifyKEMResult(leaf, chain, roots, spki, dns, ips); err != nil {
		return err
	}
	if err := writeKEMCertificateExclusive(certPath,
		append([]*x509.Certificate{leaf}, chain...)); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", certPath)
	ui.PrintSelected("Private Key", keyPath)
	return nil
}

func writeEncryptedKEMKey(path string, block *pem.Block) error {
	encoded := pem.EncodeToMemory(block)
	defer clear(encoded)
	file, err := openEncryptedKEMKey(path)
	if err != nil {
		return err
	}
	count, writeErr := file.Write(encoded)
	closeErr := file.Close()
	if writeErr != nil || count != len(encoded) || closeErr != nil {
		if writeErr == nil && count != len(encoded) {
			writeErr = io.ErrShortWrite
		}
		_ = os.Remove(path)
		return fmt.Errorf("writing encrypted ML-KEM key: %w",
			errors.Join(writeErr, closeErr))
	}
	return nil
}

func authorizeKEMOrder(ctx *cli.Context, client *ca.ACMEClient,
	order *acme.Order, key *mlkem.PrivateKey, payload []byte,
) error {
	proved := false
	for _, authorizationURL := range order.AuthorizationURLs {
		authorization, err := client.GetAuthz(authorizationURL)
		if err != nil {
			return err
		}
		if authorization.Identifier.Type == acme.PoP {
			if proved || len(authorization.Challenges) != 1 ||
				authorization.Challenges[0] == nil || authorization.Challenges[0].Type != acme.POP01 {
				return errors.New("ML-KEM order PoP challenge is ambiguous")
			}
			challenge := authorization.Challenges[0]
			if err := client.ValidateKEMChallenge(challenge, key, payload); err != nil {
				return err
			}
			proved = true
			continue
		}
		identifier := authorization.Identifier.Value
		if authorization.Wildcard {
			identifier = "*." + identifier
		}
		validated := false
		for _, challenge := range authorization.Challenges {
			if challenge.Type == acme.HTTP01 {
				if err := serveAndValidateHTTPChallenge(ctx, client,
					challenge, identifier); err != nil {
					return err
				}
				validated = true
				break
			}
		}
		if !validated {
			return errors.New("no supported ACME identifier challenge")
		}
	}
	if !proved {
		return errors.New("ML-KEM order has no PoP challenge")
	}
	return nil
}

func sameKEMPath(a, b string) bool {
	left, leftErr := filepath.Abs(a)
	right, rightErr := filepath.Abs(b)
	if leftErr != nil || rightErr != nil {
		return false
	}
	if filepath.Clean(left) == filepath.Clean(right) ||
		runtime.GOOS == "windows" && strings.EqualFold(left, right) {
		return true
	}
	leftInfo, leftErr := os.Stat(left)
	rightInfo, rightErr := os.Stat(right)
	return leftErr == nil && rightErr == nil &&
		os.SameFile(leftInfo, rightInfo)
}
