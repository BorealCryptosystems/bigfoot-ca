// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/google/uuid"
)

func bindMTCIdentity(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 2 || out == nil {
		return errors.New("usage: bigfoot-ca mtc bind-identity <absolute-ca.json> <authority-uuid>; stop all writers first")
	}
	id, err := uuid.Parse(args[1])
	if err != nil || id == uuid.Nil || id.String() != args[1] {
		return errors.New("MTC identity binding requires a canonical nonzero authority UUID")
	}
	cfg, err := maintenancecli.LoadOwnerOnlyCAConfig(args[0])
	if err != nil {
		return err
	}
	result, err := ca.BindLegacyMTCIdentity(ctx, cfg, id)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return errors.New("MTC identities were bound but the result could not be written")
	}
	return nil
}
