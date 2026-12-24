package cautils

import (
	"context"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
)

// OnlineProvisioners uses the same credential for discovery as for issuance.
func OnlineProvisioners(ctx *cli.Context, endpoint, root string) (provisioner.List, error) {
	opts, err := TransportOptions(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	return pki.GetProvisionersContext(context.Background(), endpoint, root, opts...)
}

// OnlineProvisionerKey retrieves only the encrypted key of the selected provisioner.
func OnlineProvisionerKey(ctx *cli.Context, endpoint, root, id string) (string, error) {
	opts, err := TransportOptions(ctx, endpoint)
	if err != nil {
		return "", err
	}
	return pki.GetProvisionerKeyContext(context.Background(), endpoint, root, id, opts...)
}
