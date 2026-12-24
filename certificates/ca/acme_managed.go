package ca

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// OpenManagedACMEAccountContext authenticates a stored Bigfoot account with
// POST-as-GET. It never registers, recovers by name or mutates the account.
func OpenManagedACMEAccountContext(ctx context.Context, directory, account string, key *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, *acme.Account, error) {
	if !validKEMResource(directory, account, "account") {
		return nil, nil, errors.New("invalid ACME account reference")
	}
	client, err := newACMEClientWithKeyModeContext(ctx, directory, key, true, opts...)
	if err != nil {
		return nil, nil, err
	}
	base := strings.TrimSuffix(directory, "/directory")
	if client.dir.NewNonce != base+"/new-nonce" || (client.dir.KeyChange != "" && client.dir.KeyChange != base+"/key-change") {
		return nil, nil, errors.New("directory resources differ from the selected provisioner")
	}
	client.strictResources = true
	client.kid = account
	response, err := client.postWithAcceptContext(ctx, nil, account, "application/json", withKid(client))
	if err != nil {
		return nil, nil, err
	}
	record, err := client.readGenericAccountResponse(response, "")
	if err != nil {
		return nil, nil, err
	}
	if record.OrdersURL != account+"/orders" {
		return nil, nil, errors.New("unexpected ACME account orders resource")
	}
	return client, record, nil
}

// ValidateAccountResource checks a typed link before the account key signs
// any request. Resources under a second provisioner on the same host fail.
func (c *ACMEClient) ValidateAccountResource(endpoint, kind string) error {
	if c == nil || !c.strictResources || !validKEMResource(c.dirLoc, c.kid, "account") {
		return errors.New("missing selected ACME account")
	}
	switch kind {
	case "order", "authz", "certificate":
		if validKEMResource(c.dirLoc, endpoint, kind) {
			return nil
		}
	}
	return errors.New("invalid ACME resource for this account directory")
}

// ReadManagedOrderContext reads a signed or KEM order and checks all links
// before returning them to an application. No authorization is activated.
func (c *ACMEClient) ReadManagedOrderContext(ctx context.Context, endpoint string) (*acme.Order, error) {
	if err := c.requireGenericAuthorizationAccount(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := c.ValidateAccountResource(endpoint, "order"); err != nil {
		return nil, err
	}
	order, err := c.GetOrderContext(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	if order.FinalizeURL != endpoint+"/finalize" || (order.Status == acme.StatusValid) != (order.CertificateURL != "") {
		return nil, errors.New("inconsistent ACME order state or finalize link")
	}
	if order.CertificateURL != "" {
		if err := c.ValidateAccountResource(order.CertificateURL, "certificate"); err != nil {
			return nil, err
		}
	}
	for _, auth := range order.AuthorizationURLs {
		if err := c.ValidateAccountResource(auth, "authz"); err != nil {
			return nil, err
		}
	}
	return order, nil
}

// NewRenewalInfoClientContext loads the public directory without an account
// key. It accepts only a renewal endpoint under the selected provisioner.
func NewRenewalInfoClientContext(ctx context.Context, directory string, opts ...ClientOption) (*ACMEClient, error) {
	if !validACMEDirectorySyntax(directory) || !strings.HasSuffix(directory, "/directory") {
		return nil, errors.New("invalid ACME directory")
	}
	client, err := newACMEClientWithKeyModeContextAllowKeyless(ctx, directory, nil, true, true, opts...)
	if err != nil {
		return nil, err
	}
	if client.dir.RenewalInfo != strings.TrimSuffix(directory, "/directory")+"/renewal-info" {
		return nil, errors.New("ACME renewal information is unavailable")
	}
	client.strictResources = true
	return client, nil
}

// Keep the general-purpose DNS client contract unchanged. The managed
// directory also admits canonical IP addresses and empty PoP identifiers.
func (c *ACMEClient) supportsAuthorizationIdentifier(id acme.Identifier) bool {
	if id.Type == acme.DNS {
		return true
	}
	if !validKEMResource(c.dirLoc, c.kid, "account") {
		return false
	}
	switch id.Type {
	case acme.IP:
		ip, err := netip.ParseAddr(id.Value)
		return err == nil && ip.Zone() == "" && !ip.Is4In6() && ip.String() == id.Value
	case acme.PoP:
		return id.Value == ""
	}
	return false
}
