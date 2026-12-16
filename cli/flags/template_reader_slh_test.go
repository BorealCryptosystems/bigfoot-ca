// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package flags

import (
	"errors"
	"flag"
	"testing"

	"github.com/urfave/cli"
)

func TestGetTemplateDataWithReaderRefusesMissingInputs(t *testing.T) {
	reader := func(string) ([]byte, error) {
		return nil, errors.New("reader must not run")
	}
	if _, err := GetTemplateDataWithReader(nil, reader); err == nil {
		t.Fatal("nil context accepted")
	}
	ctx := cli.NewContext(cli.NewApp(), flag.NewFlagSet("test", flag.ContinueOnError), nil)
	if _, err := GetTemplateDataWithReader(ctx, nil); err == nil {
		t.Fatal("nil reader accepted")
	}
	if data, err := GetTemplateDataWithReader(ctx, reader); err != nil || len(data) != 0 {
		t.Fatalf("empty template data = %v, %v", data, err)
	}
}
