//go:build !go1.27

package ca

import (
	"strings"
	"testing"
)

func TestCompositeLifecycleRequiresGo127(t *testing.T) {
	_, _, selected, err := compositeInput("testdata/composite-39-chain.pem")
	if !selected || err == nil || !strings.Contains(err.Error(), "Go 1.27") {
		t.Fatalf("composite toolchain refusal: selected=%v, err=%v", selected, err)
	}
}
