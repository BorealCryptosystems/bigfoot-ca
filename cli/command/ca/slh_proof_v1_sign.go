// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cryptoutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

type slhProofV1SignRequest struct {
	CSR          string          `json:"csr"`
	Subject      string          `json:"subject"`
	SANs         []string        `json:"sans,omitempty"`
	NotBefore    string          `json:"notBefore,omitempty"`
	NotAfter     string          `json:"notAfter,omitempty"`
	TemplateData json.RawMessage `json:"templateData,omitempty"`
	Confirmation struct {
		Fingerprint string `json:"x5rt#S256"`
	} `json:"cnf"`
}

func slhProofV1SignCSR(path string, policyMax, bodyMax int64,
	maxBytes int64,
) ([]byte, *x509.CertificateRequest, error) {
	if policyMax <= 0 || bodyMax <= 0 || maxBytes <= 0 {
		return nil, nil, errors.New("SLH proof CSR limits are invalid")
	}
	encoded, err := slhReadLimited(path, bodyMax)
	if err != nil {
		return nil, nil, err
	}
	block, trailing := pem.Decode(bytes.TrimSpace(encoded))
	if block == nil || block.Type != "CERTIFICATE REQUEST" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(trailing)) != 0 ||
		len(block.Bytes) == 0 || int64(len(block.Bytes)) > policyMax {
		return nil, nil, errors.New("SLH proof CSR PEM or DER exceeds its limit or is invalid")
	}
	if request, parseErr := composite.ParseSLHCertificateRequest(block.Bytes,
		utils.SLHDERLimits(maxBytes)); parseErr == nil {
		if err := request.VerifySignature(); err != nil {
			return nil, nil, errors.New("SLH proof CSR signature is invalid")
		}
		metadata, err := request.Metadata()
		return block.Bytes, metadata, err
	}
	metadata, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || metadata.CheckSignature() != nil {
		return nil, nil, errors.New("SLH proof CSR signature is invalid")
	}
	return block.Bytes, metadata, nil
}

func slhSignV1(ctx *cli.Context, csrFile, certFile string,
	chain [][]byte, signer crypto.Signer, maxBytes int64,
) (result error) {
	if ctx.Bool("offline") || ctx.String("token") != "" || len(chain) == 0 {
		return errors.New("online SLH X5C proof cannot be combined with offline mode or an OTT")
	}
	policy, err := slhProofV1Policy(ctx)
	if err != nil {
		return err
	}
	csrDER, metadata, err := slhProofV1SignCSR(csrFile,
		policy.CSRDERBytes, policy.BodyBytes, maxBytes)
	if err != nil {
		return err
	}
	if err := newSignatureOutput(certFile); err != nil {
		return err
	}
	if _, err := signingAnchor(ctx, maxBytes, utils.SLHDERLimits(maxBytes), time.Now()); err != nil {
		return err
	}
	if err := utils.CheckCSRUsages(ctx, metadata); err != nil {
		return err
	}
	if metadata.Subject.CommonName == "" {
		return errors.New("SLH proof signing subject is missing")
	}
	_, _, err = flags.ParseTimeDuration(ctx)
	if err != nil {
		return err
	}
	templateData, err := SLHProofV1TemplateData(ctx)
	if err != nil {
		return err
	}
	sans := mergeSans(ctx.StringSlice("san"), metadata)
	if len(sans) == 0 {
		sans = []string{metadata.Subject.CommonName}
	}
	digest := sha256.Sum256(csrDER)
	request := slhProofV1SignRequest{
		CSR: string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: csrDER,
		})),
		Subject:      metadata.Subject.CommonName,
		SANs:         sans,
		NotBefore:    ctx.String("not-before"),
		NotAfter:     ctx.String("not-after"),
		TemplateData: templateData,
	}
	request.Confirmation.Fingerprint = base64.RawURLEncoding.EncodeToString(digest[:])
	requestJSON, err := json.Marshal(request)
	if err != nil {
		return errors.New("SLH proof signing request cannot be encoded")
	}
	body, policy, err := slhLifecycleV1Body(ctx, chain, signer, maxBytes,
		"sign", "x509.sign", requestJSON)
	if err != nil {
		return err
	}
	if int64(len(requestJSON)) > policy.BodyBytes {
		return errors.New("SLH proof signing request exceeds its limit")
	}
	if err := selectSLHServiceRoot(ctx); err != nil {
		return err
	}
	caURL, err := compositeCAURL(ctx)
	if err != nil {
		return err
	}
	client, err := slhLifecycleV1Client(ctx, caURL)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	response, err := client.SignWithSLHProofV1(context.Background(),
		body, policy.BodyBytes, policy.ResponseBytes)
	if err != nil {
		return err
	}
	defer func() { result = cautils.ReportIssuanceResult(ctx.App.Writer, response, result) }()
	if err := validateSLHResponseSPKI(ctx,
		metadata.RawSubjectPublicKeyInfo, response); err != nil {
		return err
	}
	if len(response.CertChainPEM) == 0 {
		return errors.New("SLH proof signing response has no certificate chain")
	}
	leaf, err := composite.ParseMixedCertificate(response.CertChainPEM[0].Raw, utils.SLHDERLimits(maxBytes))
	if err != nil || !sameCompositeSubject(metadata.RawSubject, metadata.Extensions, leaf) || utils.CheckSigningLeaf(ctx, metadata, leaf) != nil {
		return errors.New("issued certificate differs from signed request, not installed")
	}
	if err := installIssuedCertificate(certFile, compositeBundle(response.CertChainPEM)); err != nil {
		return err
	}
	return nil
}

func slhProofV1SignAuth(ctx *cli.Context, maxBytes int64) (
	[][]byte, crypto.Signer, bool, error,
) {
	certPath := ctx.String("x5c-cert")
	if certPath == "" {
		return nil, nil, false, nil
	}
	chain, leaf, selected, err := slhLifecycleInput(certPath, maxBytes)
	if err != nil {
		return nil, nil, selected, err
	}
	if !selected && slhLifecycleKMSURI(certPath) {
		certificates, loadErr := cryptoutil.LoadCertificate(ctx.String("kms"), certPath)
		if loadErr != nil {
			return nil, nil, true, loadErr
		}
		if len(certificates) == 0 || len(certificates) > maxCompositeCLIChainCertificates {
			return nil, nil, true, errors.New("SLH proof X5C KMS certificate chain is invalid")
		}
		chain = make([][]byte, len(certificates))
		for index, certificate := range certificates {
			if certificate == nil || len(certificate.Raw) == 0 ||
				int64(len(certificate.Raw)) > maxBytes {
				return nil, nil, true, errors.New("SLH proof X5C KMS certificate is invalid")
			}
			chain[index] = certificate.Raw
		}
		if !slhLifecycleCertificateOID(chain[0]) {
			return nil, nil, false, nil
		}
		leaf, loadErr = jose.ParseProofV1Certificate(chain[0],
			utils.SLHDERLimits(maxBytes))
		if loadErr != nil {
			return nil, nil, true, errors.New("SLH proof X5C KMS certificate is invalid")
		}
		selected = true
	}
	if !selected {
		return nil, nil, false, nil
	}
	for _, path := range ctx.StringSlice("x5c-chain") {
		if slhLifecycleKMSURI(path) {
			return nil, nil, true, errors.New("SLH proof X5C chain KMS URI is not qualified")
		}
		additional, readErr := slhProofV1ReadChainFile(path, maxBytes)
		if readErr != nil {
			return nil, nil, true, readErr
		}
		chain = append(chain, additional...)
		if len(chain) > maxCompositeCLIChainCertificates {
			return nil, nil, true, errors.New("SLH proof X5C chain exceeds the certificate count")
		}
	}
	keyPath := ctx.String("x5c-key")
	if keyPath == "" {
		return nil, nil, true, errors.New("SLH proof X5C key is missing")
	}
	signer, password, err := slhLifecycleSigner(ctx, keyPath, leaf, maxBytes)
	if err != nil {
		return nil, nil, true, err
	}
	clear(password)
	return chain, signer, true, nil
}

func slhProofV1ReadChainFile(path string, maxBytes int64) ([][]byte, error) {
	encoded, err := slhReadLimited(path, maxBytes)
	if err != nil {
		return nil, err
	}
	remaining := bytes.TrimSpace(encoded)
	var chain [][]byte
	for len(remaining) != 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" ||
			len(block.Headers) != 0 || len(block.Bytes) == 0 ||
			int64(len(block.Bytes)) > maxBytes {
			return nil, errors.New("SLH proof X5C chain file is invalid")
		}
		chain = append(chain, block.Bytes)
		if len(chain) > maxCompositeCLIChainCertificates {
			return nil, errors.New("SLH proof X5C chain exceeds the certificate count")
		}
		remaining = bytes.TrimSpace(rest)
	}
	if len(chain) == 0 {
		return nil, errors.New("SLH proof X5C chain file is empty")
	}
	return chain, nil
}
