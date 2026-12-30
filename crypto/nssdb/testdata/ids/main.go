// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// ids prints the three object identifiers of the single-leaf NSS fixture.
// All storage access uses the same nosql adapter as the application.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/smallstep/nosql/nssstore"
)

func identifiers(ctx context.Context, dir string) (output string, err error) {
	store, err := nssstore.Open(ctx, dir, []string{"a0"})
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	var result strings.Builder
	for _, object := range []struct {
		name  string
		area  nssstore.Area
		class byte
	}{
		{"certificate", nssstore.Public, 1},
		{"public-key", nssstore.Public, 2},
		{"private-key", nssstore.Private, 3},
	} {
		var id uint32
		found := false
		err = store.Read(ctx, object.area, nssstore.Selection{
			Equal: map[string][]byte{"a0": {0, 0, 0, object.class}},
		}, func(record nssstore.Record) error {
			if found {
				return fmt.Errorf("multiple %s objects in single-leaf fixture", object.name)
			}
			id, found = record.ID, true
			return nil
		})
		if err != nil {
			return "", err
		}
		if !found {
			return "", fmt.Errorf("missing %s in single-leaf fixture", object.name)
		}
		fmt.Fprintf(&result, "%s %d\n", object.name, id)
	}
	return result.String(), nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: nss-fixture-ids DIRECTORY")
		os.Exit(2)
	}
	// This bounds a local fixture inspection, not a production operation.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	output, err := identifiers(ctx, os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := fmt.Print(output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
