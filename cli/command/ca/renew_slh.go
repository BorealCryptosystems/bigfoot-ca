// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func slhRenew(ctx *cli.Context, certPath, keyPath string) error {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	afterRenew, err := slhAfterLifecycle(ctx, maxBytes)
	if err != nil {
		return err
	}
	if ctx.Bool("daemon") {
		return slhRenewDaemon(ctx, certPath, keyPath, maxBytes, afterRenew)
	}
	if ctx.IsSet("renew-period") {
		return errors.New("--renew-period requires --daemon")
	}
	return slhRenewOnce(ctx, certPath, keyPath, maxBytes, afterRenew)
}

func slhRenewOnce(ctx *cli.Context, certPath, keyPath string, maxBytes int64,
	afterRenew func() error,
) (result error) {
	var err error
	output := ctx.String("out")
	if output == "" {
		output = certPath
	}
	if slhLifecyclePathsAlias(output, keyPath) {
		return errors.New("SLH certificate output aliases the private key")
	}
	chain, leaf, selected, err := slhLifecycleInput(certPath, maxBytes)
	if err != nil {
		return err
	}
	if !selected {
		return errors.New("SLH certificate bundle is unavailable")
	}
	signer, password, err := slhLifecycleSigner(ctx, keyPath, leaf, maxBytes)
	if err != nil {
		return err
	}
	defer clear(password)
	metadata, err := leaf.Metadata()
	if err != nil || len(chain) < 2 {
		return errors.New("SLH certificate chain metadata is invalid")
	}
	if err := utils.PreserveExpectedEKUs(ctx, metadata); err != nil {
		return err
	}
	withinWindow, err := slhLifecycleWithinWindow(ctx, metadata.NotBefore,
		metadata.NotAfter, "renewed")
	if err != nil {
		return err
	}
	if !withinWindow {
		return nil
	}
	if err := validateSLHResponseSPKIAt(ctx, leaf.SubjectPublicKeyInfoDER(),
		compositeAPIResponse(chain), metadata.NotAfter.Add(-time.Minute)); err != nil {
		return err
	}
	var caURL string
	var offline *cautils.OfflineCA
	if ctx.Bool("offline") {
		offline, err = compositeOfflineClient(ctx)
	} else {
		if err = selectSLHServiceRoot(ctx); err == nil {
			caURL, err = compositeCAURL(ctx)
		}
	}
	if err != nil {
		return err
	}
	var response *api.SignResponse
	if offline != nil {
		response, err = offline.RenewSLH(chain, signer,
			nil, utils.SLHDERLimits(maxBytes))
	} else {
		response, err = slhRenewV1(ctx, caURL, chain, signer, maxBytes)
	}
	if err != nil {
		return err
	}
	defer func() { result = cautils.ReportIssuanceResult(ctx.App.Writer, response, result) }()
	if err := validateSLHResponseSPKI(ctx, leaf.SubjectPublicKeyInfoDER(),
		response); err != nil {
		return err
	}
	if err := checkMixedRenewalIdentity(metadata, chain[1], response); err != nil {
		return err
	}
	if err := compositeOutput(ctx, certPath, output, response.CertChainPEM); err != nil {
		return err
	}
	ui.Printf("Your certificate has been saved in %s.\n", output)
	return afterRenew()
}
