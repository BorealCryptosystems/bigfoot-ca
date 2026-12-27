// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

type slhProofV1RevokeRequest struct {
	IssuanceID string `json:"issuanceId,omitempty"`
	Serial     string `json:"serial"`
	ReasonCode int    `json:"reasonCode"`
	Reason     string `json:"reason"`
	Passive    bool   `json:"passive"`
}

func slhRevokeV1(ctx *cli.Context, certFile, keyFile string, publication *cautils.PublicationCheck) (bool, error) {
	if ctx.Bool("offline") || certFile == "" {
		return false, nil
	}
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return true, err
	}
	chain, leaf, selected, err := slhLifecycleInput(certFile, maxBytes)
	if err != nil || !selected {
		return selected, err
	}
	issuanceID, err := revokeIssuanceReference(ctx)
	if err != nil {
		return true, err
	}
	if ctx.String("token") != "" || keyFile == "" || ctx.NArg() > 1 {
		return true, errors.New("SLH proof revocation requires a certificate and key without an OTT")
	}
	metadata, err := leaf.Metadata()
	if err != nil || metadata.SerialNumber == nil {
		return true, errors.New("SLH proof revocation certificate has no serial")
	}
	serial := metadata.SerialNumber.String()
	if ctx.NArg() == 1 {
		value, valid := new(big.Int).SetString(ctx.Args().Get(0), 0)
		if !valid || value.Sign() <= 0 {
			return true, errors.New("SLH proof revocation serial is invalid")
		}
		serial = value.String()
	}
	if !publication.Matches(serial) {
		return true, errors.New("revocation serial differs from --check-crl target")
	}
	reasonCode, err := ReasonCodeToNum(ctx.String("reasonCode"))
	if err != nil {
		return true, err
	}
	signer, password, err := slhLifecycleSigner(ctx, keyFile, leaf, maxBytes)
	if err != nil {
		return true, err
	}
	defer clear(password)
	request, err := json.Marshal(slhProofV1RevokeRequest{
		IssuanceID: issuanceID,
		Serial:     serial, ReasonCode: reasonCode,
		Reason: ctx.String("reason"), Passive: true,
	})
	if err != nil {
		return true, errors.New("SLH proof revocation request cannot be encoded")
	}
	body, policy, err := slhLifecycleV1Body(ctx, chain, signer,
		maxBytes, "revoke", "x509.revoke", request)
	if err != nil {
		return true, err
	}
	if err := selectSLHServiceRoot(ctx); err != nil {
		return true, err
	}
	caURL, err := compositeCAURL(ctx)
	if err != nil {
		return true, err
	}
	client, err := slhLifecycleV1Client(ctx, caURL)
	if err != nil {
		return true, err
	}
	defer client.CloseIdleConnections()
	response, err := client.RevokeWithSLHProofV1(context.Background(), body, policy.BodyBytes, policy.ResponseBytes)
	if err != nil {
		return true, err
	}
	return true, reportRevocationResponse(ctx, serial, response, publication)
}
