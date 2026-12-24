package ca

import (
	"context"
	"errors"
	"testing"
)

func TestACMEOperationCanceledBeforeDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var c *ACMEClient
	check := func(op string, err error) {
		t.Helper()
		var unknown *ACMEMutationOutcomeUncertainError
		if !errors.Is(err, context.Canceled) || errors.As(err, &unknown) {
			t.Fatalf("%s: cancellation must precede client validation and dispatch, got %v", op, err)
		}
	}
	_, err := NewACMEClientWithAccountAlgorithmContext(ctx, "", nil, "")
	check("generate", err)
	_, err = NewACMEClientWithAccountKeyContext(ctx, "", nil, nil)
	check("register", err)
	_, err = OpenACMEClientWithAccountKeyContext(ctx, "", "", nil)
	check("open", err)
	_, err = c.GetAuthzContext(ctx, "")
	check("authorization", err)
	_, err = c.GetChallengeContext(ctx, "")
	check("challenge", err)
	check("validate", c.ValidateChallengeContext(ctx, ""))
	check("attestation", c.ValidateWithPayloadContext(ctx, "", nil))
	check("finalize", c.FinalizeOrderContext(ctx, "", nil))
}
