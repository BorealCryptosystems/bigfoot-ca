// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package maintenancecli prints metadata for offline maintenance commands.
package maintenancecli

import (
	"fmt"
	"io"
)

// PrintInfo handles a sole help or version argument without opening CA data.
// Other arguments are left to each command's strict parser.
func PrintInfo(args []string, name, version, buildTime, usage string, output io.Writer) (bool, error) {
	if len(args) != 1 {
		return false, nil
	}
	var err error
	switch args[0] {
	case "-h", "--help":
		_, err = fmt.Fprintln(output, usage)
	case "-version", "--version":
		_, err = fmt.Fprintf(output, "%s/%s (%s)\n", name, version, buildTime)
	default:
		return false, nil
	}
	return true, err
}
