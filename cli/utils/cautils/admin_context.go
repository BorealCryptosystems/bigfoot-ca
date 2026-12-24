// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"context"
	"os"
	"os/signal"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/smallstep/linkedca"
	"github.com/urfave/cli"
)

// AdminCommandContext binds administrative requests and pagination to
// interruption of the foreground command. The caller must stop notification.
func AdminCommandContext() (context.Context, context.CancelFunc) {
	return CommandContext()
}

// CommandContext binds all phases of one foreground operation to interrupt.
// The caller must stop notification on every return path.
func CommandContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

// RemoteProvisionerClient adapts remote requests to the existing local and
// remote CRUD interfaces for the lifetime of a single CLI action.
type RemoteProvisionerClient struct {
	ctx    context.Context
	client *ca.AdminClient
}

func NewRemoteProvisionerClient(ctx context.Context, cliCtx *cli.Context) (*RemoteProvisionerClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := NewAdminClient(cliCtx)
	if err != nil {
		return nil, err
	}
	return &RemoteProvisionerClient{ctx: ctx, client: c}, nil
}
func (c *RemoteProvisionerClient) GetProvisioner(opts ...ca.ProvisionerOption) (*linkedca.Provisioner, error) {
	return c.client.GetProvisionerWithContext(c.ctx, opts...)
}

func (c *RemoteProvisionerClient) RemoveProvisioner(opts ...ca.ProvisionerOption) error {
	return c.client.RemoveProvisionerWithContext(c.ctx, opts...)
}

func (c *RemoteProvisionerClient) CreateProvisioner(prov *linkedca.Provisioner) (*linkedca.Provisioner, error) {
	return c.client.CreateProvisionerWithContext(c.ctx, prov)
}

func (c *RemoteProvisionerClient) UpdateProvisioner(name string, prov *linkedca.Provisioner) error {
	return c.client.UpdateProvisionerWithContext(c.ctx, name, prov)
}

func (c *RemoteProvisionerClient) CreateProvisionerWebhook(provisionerName string, wh *linkedca.Webhook) (*linkedca.Webhook, error) {
	return c.client.CreateProvisionerWebhookWithContext(c.ctx, provisionerName, wh)
}

func (c *RemoteProvisionerClient) UpdateProvisionerWebhook(provisionerName string, wh *linkedca.Webhook) (*linkedca.Webhook, error) {
	return c.client.UpdateProvisionerWebhookWithContext(c.ctx, provisionerName, wh)
}

func (c *RemoteProvisionerClient) DeleteProvisionerWebhook(provisionerName, webhookName string) error {
	return c.client.DeleteProvisionerWebhookWithContext(c.ctx, provisionerName, webhookName)
}
