// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"path/filepath"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// slhProofV1Policy keeps the CLI's proof bounds aligned with the authority
// defaults. Explicit flags permit a client to match a differently configured
// authority without affecting classic or composite lifecycle requests.
func slhProofV1Policy(ctx *cli.Context) (config.SLHProofPolicy, error) {
	return utils.SLHProofPolicy(ctx)
}

func slhRenewV1(ctx *cli.Context, caURL string, chain [][]byte,
	signer crypto.Signer, maxBytes int64,
) (*api.SignResponse, error) {
	body, policy, err := slhLifecycleV1Body(ctx, chain, signer,
		maxBytes, "renew", "x509.renew", json.RawMessage(`{}`))
	if err != nil {
		return nil, err
	}
	client, err := slhLifecycleV1Client(ctx, caURL)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	return client.RenewWithSLHProofV1(context.Background(),
		body, policy.BodyBytes, policy.ResponseBytes)
}

func slhRekeyV1(ctx *cli.Context, caURL string, chain [][]byte,
	signer crypto.Signer, csrDER []byte, maxBytes int64,
) (*api.SignResponse, error) {
	policy, err := slhProofV1Policy(ctx)
	if err != nil {
		return nil, err
	}
	if len(csrDER) == 0 || int64(len(csrDER)) > policy.CSRDERBytes {
		return nil, errors.New("SLH proof rekey CSR exceeds its DER limit")
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csrDER,
	})
	request, err := json.Marshal(struct {
		CSR string `json:"csr"`
	}{CSR: string(csrPEM)})
	if err != nil {
		return nil, errors.New("SLH proof rekey request cannot be encoded")
	}
	body, policy, err := slhLifecycleV1Body(ctx, chain, signer,
		maxBytes, "rekey", "x509.rekey", request)
	if err != nil {
		return nil, err
	}
	client, err := slhLifecycleV1Client(ctx, caURL)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	return client.RekeyWithSLHProofV1(context.Background(),
		body, policy.BodyBytes, policy.ResponseBytes)
}

func slhLifecycleV1Body(ctx *cli.Context, chain [][]byte,
	signer crypto.Signer, maxBytes int64, operation, route string,
	request json.RawMessage,
) ([]byte, config.SLHProofPolicy, error) {
	if ctx.Bool("offline") || len(chain) == 0 || signer == nil {
		return nil, config.SLHProofPolicy{}, errors.New("online SLH proof input is invalid")
	}
	authorityID := ctx.String("authority-id")
	provisionerID := ctx.String("provisioner-id")
	if authorityID == "" || provisionerID == "" {
		return nil, config.SLHProofPolicy{}, errors.New("online SLH operation requires --authority-id and --provisioner-id")
	}
	policy, err := slhProofV1Policy(ctx)
	if err != nil {
		return nil, config.SLHProofPolicy{}, err
	}
	rootPath := ctx.String("ca-root")
	if rootPath == "" {
		rootPath = pki.GetRootCAPath()
	}
	rootDER, err := readSLHRootCertificate(rootPath, maxBytes)
	if err != nil {
		return nil, config.SLHProofPolicy{}, err
	}
	presented := chain
	if ctx.Bool("slh-proof-reference-only") {
		presented = nil
	} else if len(presented) > 1 && (bytes.Equal(presented[len(presented)-1], rootDER) ||
		slhProofV1SelfSignedAnchor(presented[len(presented)-1], maxBytes)) {
		presented = presented[:len(presented)-1]
	}
	body, err := api.BuildSLHProofV1Envelope(api.SLHProofV1ClientInput{
		AuthenticationLeafDER: chain[0],
		PresentedDER:          presented,
		Signer:                signer,
		Issuer:                provisionerID,
		AuthorityID:           authorityID,
		Operation:             operation,
		Method:                http.MethodPost,
		Route:                 route,
		Parameters:            map[string]string{},
		Request:               request,
		Policy:                policy,
		DERLimits:             utils.SLHDERLimits(maxBytes),
		Now:                   time.Now().UTC(),
	})
	if err != nil {
		return nil, config.SLHProofPolicy{}, err
	}
	return body, policy, nil
}

// A presented X5C chain can have a different trust anchor from the CA that
// signs the requested output. Only a verified self-signed final certificate
// is omitted; a cross-signed intermediate must remain in the presentation.
func slhProofV1SelfSignedAnchor(der []byte, maxBytes int64) bool {
	if slh, err := composite.ParseSLHCertificate(der,
		utils.SLHDERLimits(maxBytes)); err == nil {
		metadata, metadataErr := slh.Metadata()
		return metadataErr == nil && metadata.IsCA &&
			slh.VerifySignature(slh) == nil
	}
	classic, err := x509.ParseCertificate(der)
	return err == nil && classic.IsCA && classic.CheckSignatureFrom(classic) == nil
}

func slhLifecycleV1Client(ctx *cli.Context, caURL string) (*clientca.Client, error) {
	serviceRoot := ctx.String("root")
	if serviceRoot == "" {
		return nil, errors.New("SLH CA requires a trusted service TLS root")
	}
	options := []clientca.ClientOption{
		clientca.WithRootFile(filepath.Clean(serviceRoot)),
	}
	if ctx.IsSet("slh-proof-request-timeout") {
		timeout := ctx.Duration("slh-proof-request-timeout")
		if timeout <= 0 {
			return nil, errors.New("SLH proof request timeout must be positive")
		}
		options = append(options, clientca.WithTimeout(timeout))
	}
	client, err := cautils.NewOnlineClient(ctx, caURL, options...)
	if err != nil {
		return nil, err
	}
	return client, nil
}
