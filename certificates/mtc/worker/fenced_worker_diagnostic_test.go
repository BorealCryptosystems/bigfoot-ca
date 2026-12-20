// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
)

type failedCheckpointRead struct {
	Log
	err error
}

func (log failedCheckpointRead) Published() (checkpoint.State, error) {
	return checkpoint.State{}, log.err
}

func TestFencedWorkerPreservesCheckpointReadError(t *testing.T) {
	cause := errors.New("read failed")
	worker := &Worker{
		journal: failedCheckpointRead{err: cause},
		fenced:  &fencedWorker{},
	}
	progressed, err := worker.StepFenced(context.Background())
	if progressed || !errors.Is(err, cause) ||
		!strings.Contains(err.Error(), "read fenced checkpoint state") {
		t.Fatalf("checkpoint read error was not attributed: %v", err)
	}
}
