// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/x509"
	"errors"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

var successorRootFlag = cli.StringFlag{
	Name:  "successor-ca-root",
	Usage: "Trusted signing root PEM for the new native chain during a managed issuer change. Requires --ca-root for the previous chain and single-run online mode.",
}

// Read the operator's pin once, before the server can issue a successor.
// It cannot replace the anchor used to authenticate the predecessor.
func requestedSuccessorRoot(ctx *cli.Context) ([]byte, error) {
	if !ctx.IsSet("successor-ca-root") {
		return nil, nil
	}
	if ctx.Bool("offline") || ctx.Bool("daemon") || ctx.String("ca-root") == "" || ctx.String("successor-ca-root") == "" {
		return nil, errors.New("--successor-ca-root requires --ca-root and single-run online mode")
	}
	limit, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return nil, err
	}
	root, err := readSLHRootCertificate(ctx.String("successor-ca-root"), limit)
	if err != nil || composite.ValidateMixedTrustAnchor(root, time.Now(), utils.SLHDERLimits(limit)) != nil {
		return nil, errors.New("invalid successor signing anchor (--successor-ca-root)")
	}
	return root, nil
}

func checkNewNativeKey(leaf *x509.Certificate, signer crypto.Signer) error {
	if _, err := provisioner.SignatureSubjectName(signer.Public()); err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return err
	}
	old, err := identity.ParseSPKI(leaf.RawSubjectPublicKeyInfo)
	if err != nil {
		return err
	}
	next, err := identity.ParseSPKI(der)
	if err != nil {
		return err
	}
	relation, err := decision.CompareSubjectKeys(old, next)
	if err != nil || relation != decision.NewKey {
		return errors.New("rekey requires independent new key material")
	}
	return nil
}
