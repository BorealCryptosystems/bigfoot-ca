package cautils

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

// IntegrationFailure identifies only states established by the operation.
// It carries no remote error text, account identifier or protected URL.
type IntegrationFailure uint8

const (
	Refused IntegrationFailure = iota + 2
	ServiceUnavailable
	OutcomeUnknown
	IssuedNotInstalled
)

func (code IntegrationFailure) OperationExitStatus() int { return int(code) }

func (code IntegrationFailure) Error() string {
	switch code {
	case Refused:
		return "operation refused"
	case ServiceUnavailable:
		return "service unavailable"
	case IssuedNotInstalled:
		return "certificate verified but not installed"
	default:
		return "operation outcome unknown"
	}
}

// ACMEFailure never promotes a transport error or unreadable response to an
// authoritative rejection. A validated ACME problem can still be transient.
func ACMEFailure(err error) IntegrationFailure {
	var unknown *ca.ACMEMutationOutcomeUncertainError
	if errors.As(err, &unknown) {
		return OutcomeUnknown
	}
	var generic *ca.GenericACMEProblemError
	if errors.As(err, &generic) && generic.HTTPStatus >= 400 && generic.HTTPStatus < 500 &&
		generic.HTTPStatus != http.StatusRequestTimeout && generic.HTTPStatus != http.StatusTooManyRequests {
		return Refused
	}
	var problem *acme.Error
	if errors.As(err, &problem) && problem.Status >= 400 && problem.Status < 500 &&
		problem.Status != http.StatusRequestTimeout && problem.Status != http.StatusTooManyRequests {
		return Refused
	}
	return OutcomeUnknown
}

// InstallationFailure is called only after chain and intent verification.
func InstallationFailure(cmd *cli.Context, serial string) error {
	if cmd.Bool("order-json") {
		err := json.NewEncoder(cmd.App.Writer).Encode(map[string]any{
			"status": acme.StatusValid, "effect": "issued", "installed": false, "serial": serial,
		})
		if err != nil {
			return errors.Join(IssuedNotInstalled, err)
		}
	}
	return fmt.Errorf("%w; preserve the order file and use a new output path", IssuedNotInstalled)
}
