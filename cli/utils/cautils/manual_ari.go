// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

// ShowManualRenewalInformation reports advisory ARI data returned by the
// ACME client. A failed query warns the operator but does not authorize or
// prevent a manual renewal; the caller still sends and verifies `replaces`.
func ShowManualRenewalInformation(w io.Writer, info *ca.ACMERenewalInfo, queryErr error) error {
	if queryErr != nil {
		_, err := fmt.Fprintln(w,
			"Warning: ACME renewal information is unavailable; manual lifecycle action continues with the canonical replacement identifier.")
		return err
	}
	if info == nil {
		return errors.New("ACME renewal information is missing")
	}
	if _, err := fmt.Fprintf(w,
		"Suggested ACME renewal window: %s to %s; check again after %s. Manual lifecycle action continues.\n",
		info.SuggestedWindow.Start.UTC().Format(time.RFC3339),
		info.SuggestedWindow.End.UTC().Format(time.RFC3339), info.RetryAfter); err != nil {
		return err
	}
	if info.ExplanationURL != "" {
		_, err := fmt.Fprintf(w, "ACME renewal explanation: %s\n", info.ExplanationURL)
		return err
	}
	return nil
}
