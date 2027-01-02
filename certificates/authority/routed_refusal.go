// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// routedRefusal projects only the facts safe for the authenticated holder.
// Group identity, revisions, restrictions and exemption records are private.
// An unavailable or unauthorized group must not act as a directory.
func routedRefusal(err, fallback error) error {
	var reason *registry.PopulationError
	if !errors.As(err, &reason) {
		return fallback
	}
	d := reason.Decision
	code := reason.Code
	var msg string
	switch code {
	case "GROUP_DENIED", "GROUP_UNKNOWN":
		code = "GROUP_UNKNOWN"
		msg = "Unknown or unauthorized certificate group"
	case "REKEY_REQUIRED":
		msg = "Rekey required for the current key " + algorithmLabel(d.Subject)
	case "SUBJECT_ALGORITHM_DENIED":
		msg = "Subject profile " + algorithmLabel(d.Subject) + " is not allowed"
		if len(d.Profiles) != 0 {
			msg += ". Configured profiles " + algorithmList(d.Profiles)
		}
	case "NO_ACTIVE_WINDOW", "OPERATION_DENIED":
		msg = "Operation not permitted at this time"
	case "ISSUER_UNAVAILABLE":
		msg = "Selected issuer unavailable"
	case "VALIDITY_EXHAUSTED":
		msg = "No valid certificate lifetime remains"
	case "RETURN_TARGET_DENIED":
		msg = "The certificate cannot return to its original group"
	case "ALGORITHM_RESTRICTED", "ALGORITHM_PROHIBITED":
		msg = "Cryptographic policy denies this operation"
	default:
		return fallback
	}
	if code != "GROUP_UNKNOWN" && len(d.RekeyProfiles) > 0 {
		msg += ". Configured rekey profiles " + algorithmList(d.RekeyProfiles)
		if d.RekeyStart.After(d.At) {
			msg += " from " + d.RekeyStart.UTC().Format(time.RFC3339)
		}
		msg += ". Eligibility requires a new key and current authorization"
	} else if code == "REKEY_REQUIRED" {
		msg += ". No eligible rekey profile could be established"
	}
	if code != "GROUP_UNKNOWN" && d.NextChange.After(d.At) {
		msg += ". Next policy boundary " + d.NextChange.UTC().Format(time.RFC3339)
	}
	return &errs.Error{Status: http.StatusForbidden, Code: code, Msg: msg, Err: errors.New(code)}
}

func algorithmList(values []decision.Algorithm) string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = algorithmLabel(value)
	}
	return strings.Join(out, ", ")
}

func algorithmLabel(a decision.Algorithm) string {
	if a.Curve != "" {
		return a.Name + " " + a.Curve
	}
	if a.Bits != 0 {
		return a.Name + " " + strconv.FormatUint(uint64(a.Bits), 10)
	}
	return a.Name
}
