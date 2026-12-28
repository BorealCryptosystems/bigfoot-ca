// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"flag"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// Refusal precedes file reads and authority access. No fake business component
// supplies the missing CSR or authority in these input-boundary tests.
func TestIssuerSelectionSignRefusals(t *testing.T) {
	for _, args := range [][]string{
		{"--issuer-generation="},
		{"--issuer-generation=d7a6fa32-b2f4-4408-923c-e901d8123a94", "--issuer-generation=d7a6fa32-b2f4-4408-923c-e901d8123a94"},
		{"--issuer-generation=d7a6fa32-b2f4-4408-923c-e901d8123a94", "--offline"},
		{"--issuer-generation=d7a6fa32-b2f4-4408-923c-e901d8123a94", "--acme=https://acme.example/directory"},
		{"--issuer-generation=d7a6fa32-b2f4-4408-923c-e901d8123a94", "--x5c-cert=unused.pem"},
	} {
		set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
		for _, option := range signCertificateCommand().Flags {
			option.Apply(set)
		}
		require.NoError(t, set.Parse(append(args, "absent.csr", "absent.crt")))
		err := signCertificateAction(cli.NewContext(cli.NewApp(), set, nil))
		require.ErrorContains(t, err, "--issuer-generation")
	}
}

func TestIssuerSelectionTokenRefusals(t *testing.T) {
	const choice = "--issuer-generation=d7a6fa32-b2f4-4408-923c-e901d8123a94"
	for _, args := range [][]string{
		{"--issuer-generation="},
		{choice, choice},
		{choice},
		{choice, "--offline"},
		{choice, "--ssh"},
		{choice, "--revoke"},
		{choice, "--renew"},
		{choice, "--rekey"},
		{choice, "--x5c-cert=unused.pem"},
	} {
		set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
		for _, option := range tokenCommand().Flags {
			option.Apply(set)
		}
		require.NoError(t, set.Parse(append(args, "bound.example")))
		err := tokenAction(cli.NewContext(cli.NewApp(), set, nil))
		require.ErrorContains(t, err, "--issuer-generation")
	}
}

func TestIssuerSelectionCertificateRefusals(t *testing.T) {
	const choice = "--issuer-generation=d7a6fa32-b2f4-4408-923c-e901d8123a94"
	for _, args := range [][]string{
		{"--issuer-generation="},
		{choice, choice},
		{choice, "--offline"},
		{choice, "--acme=https://acme.example/directory"},
		{choice, "--x5c-cert=unused.pem"},
		{choice, "--retrieve-order"},
		{choice, "--kty=ML-KEM-768"},
	} {
		set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
		for _, option := range certificateCommand().Flags {
			option.Apply(set)
		}
		require.NoError(t, set.Parse(append(args, "bound.example", "absent.crt", "absent.key")))
		err := certificateAction(cli.NewContext(cli.NewApp(), set, nil))
		require.ErrorContains(t, err, "--issuer-generation")
	}
}
