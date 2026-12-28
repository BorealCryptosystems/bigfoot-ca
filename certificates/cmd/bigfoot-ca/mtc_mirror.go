// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

func prepareMTCMirror(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 3 || ctx == nil || out == nil {
		return errors.New("usage: bigfoot-ca mtc prepare-mirror <absolute-old-ca.json> <absolute-new-mirror.json> <absolute-password-file>; stop all writers first")
	}
	ctx, cancel := context.WithTimeout(ctx, 300*time.Second)
	defer cancel()
	previous, err := maintenancecli.LoadOwnerOnlyCAConfig(args[0])
	if err != nil {
		return err
	}
	service, err := maintenancecli.ReadOwnerOnlyFile(args[1], ca.MaxMTCServiceConfigurationBytes)
	if err != nil {
		return err
	}
	password, err := maintenancecli.ReadOwnerOnlyFile(args[2], 4096)
	if err != nil {
		return err
	}
	defer clear(password)
	trimmed := bytes.TrimRightFunc(password, unicode.IsSpace)
	note, err := ca.PrepareMTCMirrorChange(ctx, previous, service, trimmed)
	if err != nil {
		return err
	}
	if _, err := out.Write(note); err != nil {
		return errors.New("MTC mirror signer changed but its checkpoint could not be written")
	}
	return nil
}

func changeMTCMirror(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 3 || ctx == nil || out == nil {
		return errors.New("usage: bigfoot-ca mtc change-mirror <absolute-old-ca.json> <absolute-new-ca.json> <absolute-checkpoint-note>; stop all writers first")
	}
	ctx, cancel := context.WithTimeout(ctx, 300*time.Second)
	defer cancel()
	previous, err := maintenancecli.LoadOwnerOnlyCAConfig(args[0])
	if err != nil {
		return err
	}
	next, err := maintenancecli.LoadOwnerOnlyCAConfig(args[1])
	if err != nil {
		return err
	}
	note, err := maintenancecli.ReadOwnerOnlyFile(args[2], ca.MaxMTCMirrorChangeNoteBytes)
	if err != nil {
		return err
	}
	result, err := ca.ChangeMTCMirror(ctx, previous, next, note)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return errors.New("MTC mirror changed but the result could not be written")
	}
	return nil
}

func readMTCMirrorCheckpoint(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 1 || ctx == nil || out == nil {
		return errors.New("usage: bigfoot-ca mtc read-mirror-checkpoint <absolute-mirror.json>; stop all mirror writers first")
	}
	ctx, cancel := context.WithTimeout(ctx, 300*time.Second)
	defer cancel()
	service, err := maintenancecli.ReadOwnerOnlyFile(args[0], ca.MaxMTCServiceConfigurationBytes)
	if err != nil {
		return err
	}
	note, err := ca.ReadPreparedMTCMirrorCheckpoint(ctx, service)
	if err != nil {
		return err
	}
	_, err = out.Write(note)
	return err
}
