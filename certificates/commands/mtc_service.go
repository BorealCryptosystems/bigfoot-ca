// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package commands

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"
	"unicode"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
)

func init() {
	command.Register(cli.Command{
		Name:      "mtc-service",
		Usage:     "run one private MTC guard or mirror",
		UsageText: "**bigfoot-ca mtc-service** <config> **--password-file**=<file>",
		Flags: []cli.Flag{
			cli.StringFlag{
				Name:  "password-file",
				Usage: "file containing the password for encrypted MTC service keys",
			},
		},
		Action: mtcServiceAction,
	})
}

func mtcServiceAction(ctx *cli.Context) error {
	if ctx.NArg() != 1 || ctx.String("password-file") == "" {
		return errors.New("MTC service requires one configuration and --password-file")
	}
	file, err := os.Open(ctx.String("password-file"))
	if err != nil {
		return err
	}
	password, readErr := io.ReadAll(io.LimitReader(file, 4097))
	closeErr := file.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		clear(password)
		return closeErr
	}
	defer clear(password)
	if len(password) > 4096 {
		return errors.New("MTC service password file exceeds 4096 bytes")
	}
	password = bytes.TrimRightFunc(password, unicode.IsSpace)
	if len(password) == 0 {
		return errors.New("MTC service password file is empty")
	}
	serviceContext, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()
	return ca.RunMTCService(serviceContext, ctx.Args().First(),
		password)
}
