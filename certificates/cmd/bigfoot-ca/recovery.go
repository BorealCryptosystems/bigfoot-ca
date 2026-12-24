// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/poprepair"
)

func recoveryDigest(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: bigfoot-ca recovery digest <absolute-ca.json>")
	}
	raw, err := maintenancecli.ReadOwnerOnlyFile(args[0], config.MaxConfigurationFileSize)
	if err != nil {
		return err
	}
	defer clear(raw)
	cfg, err := config.ParseConfigurationBytes(raw, args[0])
	if err != nil || cfg.Restoration != "suspended" {
		return errors.New("a suspended, isolated local configuration is required")
	}
	digest, err := poprepair.RecoveryDigest(cfg)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, digest)
	return err
}
