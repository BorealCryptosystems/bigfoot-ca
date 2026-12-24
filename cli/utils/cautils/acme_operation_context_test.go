package cautils

import (
	"context"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

func TestCanceledACMEOperationStopsBeforeAccess(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := openOrCreateKEMAccountContext(ctx, "", "", "", "", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("registration accessed a credential after cancellation: %v", err)
	}
	if _, err := openKEMAccountContext(ctx, "", "", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("opening accessed a credential after cancellation: %v", err)
	}
	if _, err := finalizeOrderContext(ctx, nil, &acme.Order{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("poll ignored cancellation: %v", err)
	}
}

func TestACMEClassifyWrappedProblem(t *testing.T) {
	for _, status := range []int{400, 403, 408, 429, 500} {
		want := Refused
		if status == 408 || status == 429 || status == 500 {
			want = OutcomeUnknown
		}
		err := errors.Join(errors.New("operation"), &ca.GenericACMEProblemError{HTTPStatus: status})
		if ACMEFailure(err) != want {
			t.Errorf("HTTP %d: want %v, got %v", status, want, ACMEFailure(err))
		}
	}
}
