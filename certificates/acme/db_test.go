package acme

import (
	"errors"
	"fmt"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestIsErrNotFound(t *testing.T) {
	type args struct {
		err error
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{"true ErrNotFound", args{ErrNotFound}, true},
		{"true nosql missing", args{database.ErrNotFound}, true},
		{"true wrapped ErrNotFound", args{fmt.Errorf("something failed: %w", ErrNotFound)}, true},
		{"true wrapped nosql missing", args{fmt.Errorf("something failed: %w", database.ErrNotFound)}, true},
		{"false nil", args{nil}, false},
		{"false conflict", args{database.ErrTransactionConflict}, false},
		{"false other", args{errors.New("not found")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsErrNotFound(tt.args.err); got != tt.want {
				t.Errorf("IsErrNotFound() = %v, want %v", got, tt.want)
			}
		})
	}
}
