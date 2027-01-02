// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package flags

import (
	"flag"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func TestCertificatePopulationFlag(t *testing.T) {
	for _, tc := range []struct {
		values []string
		ok     bool
	}{
		{nil, true}, {[]string{"default"}, true}, {[]string{"Sites Montréal"}, true},
		{[]string{"all"}, false}, {[]string{" a"}, false}, {[]string{"a "}, false},
		{[]string{"x\n"}, false}, {[]string{""}, false}, {[]string{"", "a"}, false},
		{[]string{"a", "a"}, false}, {[]string{"a", "b"}, false},
		{[]string{"\ufffd"}, false}, {[]string{"d7a6fa32-b2f4-4408-923c-e901d8123a94"}, false},
	} {
		set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
		CertificatePopulation.Apply(set)
		for _, value := range tc.values {
			require.NoError(t, set.Set("population", value))
		}
		gen, group, err := ParseIssuerSelection(cli.NewContext(cli.NewApp(), set, nil))
		require.Nil(t, gen)
		require.Equal(t, tc.ok, err == nil, "%q", tc.values)
		if tc.ok && tc.values != nil {
			require.NotNil(t, group)
			require.Equal(t, tc.values[0], *group)
		} else {
			require.Nil(t, group)
		}
	}
}

func TestParseIssuerGeneration(t *testing.T) {
	const valid = "d7a6fa32-b2f4-4408-923c-e901d8123a94"
	for _, tc := range []struct {
		name string
		args []string
		bad  bool
	}{
		{"omitted", nil, false},
		{"valid", []string{"--issuer-generation=" + valid}, false},
		{"empty", []string{"--issuer-generation="}, true},
		{"zero", []string{"--issuer-generation=00000000-0000-0000-0000-000000000000"}, true},
		{"uppercase", []string{"--issuer-generation=D7A6FA32-B2F4-4408-923C-E901D8123A94"}, true},
		{"whitespace", []string{"--issuer-generation= " + valid}, true},
		{"duplicate", []string{"--issuer-generation=" + valid, "--issuer-generation=" + valid}, true},
		{"replaced empty", []string{"--issuer-generation=", "--issuer-generation=" + valid}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
			IssuerGeneration.Apply(set)
			require.NoError(t, set.Parse(tc.args))
			selected, err := ParseIssuerGeneration(cli.NewContext(cli.NewApp(), set, nil))
			if tc.bad {
				require.Error(t, err)
				require.Nil(t, selected)
			} else if tc.args == nil {
				require.NoError(t, err)
				require.Nil(t, selected)
			} else {
				require.NoError(t, err)
				require.NotNil(t, selected)
				require.Equal(t, valid, *selected)
			}
		})
	}
}
