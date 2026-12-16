package utils

import (
	"flag"
	"fmt"
	"testing"

	"github.com/urfave/cli"
)

func TestCompositeMaxBytes(t *testing.T) {
	if got, err := CompositeMaxBytes(nil); err != nil || got != DefaultCompositeMaxBytes {
		t.Fatalf("default limit = %d, %v", got, err)
	}
	for _, item := range []struct {
		value int64
		valid bool
	}{
		{value: 64 << 20, valid: true},
		{value: 0, valid: false},
		{value: -1, valid: false},
	} {
		set := flag.NewFlagSet("step", flag.ContinueOnError)
		set.Int64("composite-max-bytes", DefaultCompositeMaxBytes, "")
		if err := set.Parse([]string{"--composite-max-bytes=" +
			fmt.Sprint(item.value)}); err != nil {
			t.Fatal(err)
		}
		ctx := cli.NewContext(cli.NewApp(), set, nil)
		got, err := CompositeMaxBytes(ctx)
		if item.valid && (err != nil || got != item.value) {
			t.Fatalf("configured limit = %d, %v", got, err)
		}
		if !item.valid && err == nil {
			t.Fatalf("invalid limit %d accepted", item.value)
		}
	}
	if got := CompositeDERLimits(DefaultCompositeMaxBytes).MaxBytes; got != int(CompositeDERMaxBytes) {
		t.Fatalf("DER limit = %d", got)
	}
	if got := CompositeDERLimits(1024).MaxBytes; got != 1024 {
		t.Fatalf("custom DER limit = %d", got)
	}
}
