// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	adminapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/linkedca"
	"github.com/urfave/cli"
	"google.golang.org/protobuf/proto"
)

type slhAdminRealCAInput struct {
	cliContext        *cli.Context
	authority         *authority.Authority
	issuedMetadata    *x509.Certificate
	issued            *composite.SLHCertificate
	leafDER           []byte
	keyPath           string
	certPath          string
	passwordPath      string
	clientTLSRootPath string
	serverURL         string
	authorityID       string
	loaded            *config.Config
	limits            composite.DERLimits
	client            *http.Client
	textLog           *bytes.Buffer
	jsonLog           *bytes.Buffer
}

func testSLHAdminRealCA(t *testing.T, input slhAdminRealCAInput) string {
	t.Helper()
	ctx := input.cliContext
	a := input.authority
	issuedMetadata := input.issuedMetadata
	issued := input.issued
	keyPath := input.keyPath
	certPath := input.certPath
	passwordPath := input.passwordPath
	clientTLSRootPath := input.clientTLSRootPath
	serverURL := input.serverURL
	authorityID := input.authorityID
	loaded := input.loaded
	limits := input.limits
	x5cClient := input.client
	adminProvisioner, err := a.LoadProvisionerByCertificate(issuedMetadata)
	if err != nil {
		t.Fatalf("SLH admin certificate provisioner: %v", err)
	}
	registeredAdmin := &linkedca.Admin{
		ProvisionerId: adminProvisioner.GetID(),
		Subject:       issuedMetadata.Subject.CommonName,
		Type:          linkedca.Admin_ADMIN,
	}
	if err := a.StoreAdmin(context.Background(), registeredAdmin,
		adminProvisioner); err != nil {
		t.Fatalf("register SLH admin in real bbolt database: %v", err)
	}
	adminSigner, adminPassword, err := slhLifecycleSigner(ctx,
		keyPath, issued, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	clear(adminPassword)
	adminInput := api.SLHProofV1ClientInput{
		AuthenticationLeafDER: input.leafDER,
		PresentedDER:          [][]byte{input.leafDER},
		Signer:                adminSigner, Issuer: adminProvisioner.GetID(),
		AuthorityID: authorityID,
		Policy:      loaded.EffectiveSLHProofPolicy(), DERLimits: limits,
	}
	newAdminClient := func(input api.SLHProofV1ClientInput) *clientca.AdminClient {
		t.Helper()
		client, err := clientca.NewAdminClient(serverURL,
			clientca.WithRootFile(clientTLSRootPath),
			clientca.WithAdminSLHProofV1(input))
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	admins, err := newAdminClient(adminInput).GetAdmins()
	if err != nil || len(admins) == 0 {
		t.Fatalf("SLH admin GET with body proof: %v", err)
	}
	adminInput.PresentedDER = nil
	if _, err := newAdminClient(adminInput).GetAdmins(); err != nil {
		t.Fatalf("SLH admin GET by certificate thumbprint: %v", err)
	}
	adminFlags := flag.NewFlagSet("slh-admin-v1", flag.ContinueOnError)
	adminFlags.String("ca-url", "", "")
	adminFlags.String("root", "", "")
	adminFlags.String("admin-cert", "", "")
	adminFlags.String("admin-key", "", "")
	adminFlags.String("password-file", "", "")
	adminFlags.String("authority-id", "", "")
	adminFlags.String("provisioner-id", "", "")
	adminFlags.Bool("slh-proof-reference-only", false, "")
	if err := adminFlags.Parse([]string{
		"--ca-url=" + serverURL,
		"--root=" + clientTLSRootPath,
		"--admin-cert=" + certPath,
		"--admin-key=" + keyPath,
		"--password-file=" + passwordPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + adminProvisioner.GetID(),
		"--slh-proof-reference-only",
	}); err != nil {
		t.Fatal(err)
	}
	cliAdmin, err := cautils.NewAdminClient(
		cli.NewContext(cli.NewApp(), adminFlags, nil))
	if err != nil {
		t.Fatalf("CLI SLH admin client setup: %v", err)
	}
	if _, err := cliAdmin.GetAdmins(); err != nil {
		t.Fatalf("CLI SLH admin GET by reference: %v", err)
	}
	adminInput.AuthorityID = "foreign-logical-authority"
	if _, err := newAdminClient(adminInput).GetAdmins(); err == nil {
		t.Fatal("foreign SLH admin audience was accepted")
	}
	adminInput.AuthorityID = authorityID
	createAdmin := &adminapi.CreateAdminRequest{
		Subject: "slh-created-admin", Provisioner: "test",
		Type: linkedca.Admin_ADMIN,
	}
	if _, err := newAdminClient(adminInput).CreateAdmin(createAdmin); err == nil {
		t.Fatal("ordinary SLH admin created another admin")
	}
	if _, err := newAdminClient(adminInput).GetProvisionerPolicy("test"); err == nil {
		t.Fatal("ordinary SLH admin could read a scoped policy")
	} else if problem, ok := errors.AsType[*clientca.AdminClientError](err); !ok || problem.Type != "unauthorized" {
		failSLHPolicy(t, "ordinary provisioner GET (expected unauthorized)", err)
	} else {
		t.Logf("ordinary SLH admin policy GET refused: %s", problem.Type)
	}
	if _, err := a.UpdateAdmin(context.Background(),
		registeredAdmin.GetId(), &linkedca.Admin{
			Type: linkedca.Admin_SUPER_ADMIN,
		}); err != nil {
		t.Fatalf("promote SLH admin for direct mutation test: %v", err)
	}
	createdAdmin, err := newAdminClient(adminInput).CreateAdmin(createAdmin)
	if err != nil || createdAdmin == nil ||
		createdAdmin.GetSubject() != createAdmin.Subject {
		t.Fatalf("SLH admin direct POST did not create admin: %v", err)
	}
	if err := a.ReloadAdminResources(context.Background()); err != nil {
		t.Fatalf("reload admin roles after promotion: %v", err)
	}
	if fetched, err := newAdminClient(adminInput).GetAdmin(createdAdmin.GetId()); err != nil || fetched.GetId() != createdAdmin.GetId() {
		t.Fatalf("SLH admin GET by ID: %v", err)
	}
	if updated, err := newAdminClient(adminInput).UpdateAdmin(createdAdmin.GetId(),
		&adminapi.UpdateAdminRequest{Type: linkedca.Admin_ADMIN}); err != nil || updated.GetType() != linkedca.Admin_ADMIN {
		t.Fatalf("SLH admin PATCH by ID: %v", err)
	}
	if err := newAdminClient(adminInput).RemoveAdmin(createdAdmin.GetId()); err != nil {
		t.Fatalf("SLH admin DELETE by ID: %v", err)
	}
	if listed, err := newAdminClient(adminInput).GetProvisioners(); err != nil || len(listed) < 2 {
		t.Fatalf("SLH admin provisioner list: %v", err)
	}
	if selected, err := newAdminClient(adminInput).GetProvisioner(
		clientca.WithProvisionerName("test")); err != nil || selected.GetName() != "test" {
		t.Fatalf("SLH admin provisioner GET by name: %v", err)
	}
	x5cProvisioner, err := newAdminClient(adminInput).GetProvisioner(
		clientca.WithProvisionerName("x5c-test"))
	if err != nil {
		t.Fatalf("SLH admin X5C provisioner GET: %v", err)
	}
	copyProvisioner := proto.Clone(x5cProvisioner).(*linkedca.Provisioner)
	copyProvisioner.Id = ""
	copyProvisioner.Name = "slh-x5c-copy"
	createdProvisioner, err := newAdminClient(adminInput).CreateProvisioner(copyProvisioner)
	if err != nil || createdProvisioner == nil || createdProvisioner.GetId() == "" {
		t.Fatalf("SLH admin provisioner POST: %v", err)
	}
	storedProvisioner, err := newAdminClient(adminInput).GetProvisioner(
		clientca.WithProvisionerName(copyProvisioner.Name))
	if err != nil {
		t.Fatalf("SLH admin created provisioner GET: %v", err)
	}
	if err := newAdminClient(adminInput).UpdateProvisioner(copyProvisioner.Name,
		storedProvisioner); err != nil {
		t.Fatalf("SLH admin provisioner PUT: %v", err)
	}
	if err := newAdminClient(adminInput).RemoveProvisioner(
		clientca.WithProvisionerName(copyProvisioner.Name)); err != nil {
		t.Fatalf("SLH admin provisioner DELETE: %v", err)
	}
	authorityClient := newAdminClient(adminInput)
	testSLHScopedPolicy(t, "authority", authorityClient.GetAuthorityPolicy,
		authorityClient.CreateAuthorityPolicy, authorityClient.UpdateAuthorityPolicy,
		authorityClient.RemoveAuthorityPolicy)
	provisionerClient := newAdminClient(adminInput)
	testSLHScopedPolicy(t, "provisioner",
		func() (*linkedca.Policy, error) {
			return provisionerClient.GetProvisionerPolicy("test")
		},
		func(p *linkedca.Policy) (*linkedca.Policy, error) {
			return provisionerClient.CreateProvisionerPolicy("test", p)
		},
		func(p *linkedca.Policy) (*linkedca.Policy, error) {
			return provisionerClient.UpdateProvisionerPolicy("test", p)
		},
		func() error {
			return provisionerClient.RemoveProvisionerPolicy("test")
		})
	webhook := &linkedca.Webhook{
		Name: "slh-test-webhook", Url: serverURL + "/webhook",
		Kind: linkedca.Webhook_ENRICHING,
	}
	if _, err := newAdminClient(adminInput).CreateProvisionerWebhook("test", webhook); err != nil {
		t.Fatalf("SLH admin webhook POST: %v", err)
	}
	if _, err := newAdminClient(adminInput).UpdateProvisionerWebhook("test", webhook); err != nil {
		t.Fatalf("SLH admin webhook PUT: %v", err)
	}
	if err := newAdminClient(adminInput).DeleteProvisionerWebhook("test", webhook.Name); err != nil {
		t.Fatalf("SLH admin webhook DELETE: %v", err)
	}
	eabClient := newAdminClient(adminInput)
	if empty, err := eabClient.GetExternalAccountKeysPaginate("acme-test", ""); err != nil || len(empty.EAKs) != 0 {
		t.Fatalf("SLH admin EAB initial list: %v", err)
	}
	createdEAB, err := eabClient.CreateExternalAccountKey("acme-test",
		&adminapi.CreateExternalAccountKeyRequest{Reference: "slh-admin-test"})
	if err != nil || createdEAB.GetId() == "" || len(createdEAB.GetHmacKey()) != 32 {
		t.Fatalf("SLH admin EAB creation: %v", err)
	}
	if _, err := eabClient.CreateExternalAccountKey("acme-test",
		&adminapi.CreateExternalAccountKeyRequest{Reference: "slh-admin-test"}); err == nil {
		t.Fatal("SLH admin accepted duplicate EAB reference")
	}
	for _, reference := range []string{"", "slh-admin-test"} {
		listed, err := eabClient.GetExternalAccountKeysPaginate("acme-test", reference)
		if err != nil || len(listed.EAKs) != 1 ||
			listed.EAKs[0].GetId() != createdEAB.GetId() ||
			len(listed.EAKs[0].GetHmacKey()) != 0 {
			t.Fatalf("SLH admin EAB list/reference differs or leaks secret: %v", err)
		}
	}
	for _, selector := range []struct {
		reference string
		keyID     string
	}{
		{reference: "slh-admin-test"},
		{keyID: createdEAB.GetId()},
	} {
		scope := "ACME by reference"
		if selector.keyID != "" {
			scope = "ACME by key ID"
		}
		testSLHScopedPolicy(t, scope,
			func() (*linkedca.Policy, error) {
				return eabClient.GetACMEPolicy("acme-test", selector.reference, selector.keyID)
			},
			func(p *linkedca.Policy) (*linkedca.Policy, error) {
				return eabClient.CreateACMEPolicy("acme-test", selector.reference, selector.keyID, p)
			},
			func(p *linkedca.Policy) (*linkedca.Policy, error) {
				return eabClient.UpdateACMEPolicy("acme-test", selector.reference, selector.keyID, p)
			},
			func() error {
				return eabClient.RemoveACMEPolicy("acme-test", selector.reference, selector.keyID)
			})
	}
	if err := eabClient.RemoveExternalAccountKey("acme-test",
		createdEAB.GetId()); err != nil {
		t.Fatalf("SLH admin EAB deletion: %v", err)
	}
	if _, err := eabClient.GetExternalAccountKeysPaginate(
		"acme-test", "slh-admin-test"); err == nil {
		t.Fatal("SLH admin EAB reference survived deletion")
	}
	adminProof := adminInput
	adminProof.Operation = "admin"
	adminProof.Method = http.MethodGet
	adminProof.Route = "admin:get:/admins"
	adminProof.Parameters = map[string]string{"query": ""}
	adminProof.Request = json.RawMessage(`{}`)
	issueAdminHandle := func() string {
		t.Helper()
		adminProof.Now = time.Now().UTC()
		body, err := api.BuildSLHProofV1Envelope(adminProof)
		if err != nil {
			t.Fatal(err)
		}
		response, err := x5cClient.Post(serverURL+"/admin/auth/proof",
			api.SLHProofV1MediaType, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusCreated {
			t.Fatalf("admin proof exchange returned %d", response.StatusCode)
		}
		var issued struct {
			Handle string `json:"handle"`
		}
		if err := json.NewDecoder(response.Body).Decode(&issued); err != nil ||
			issued.Handle == "" {
			t.Fatalf("admin proof handle missing: %v", err)
		}
		return issued.Handle
	}
	useAdminHandle := func(handle, path string) int {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet,
			serverURL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+handle)
		response, err := x5cClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.StatusCode
	}
	handle := issueAdminHandle()
	if status := useAdminHandle(handle, "/admin/admins?cursor=other"); status != http.StatusUnauthorized {
		t.Fatalf("admin handle accepted on different query: %d", status)
	}
	if status := useAdminHandle(handle, "/admin/admins/"+registeredAdmin.GetId()); status != http.StatusUnauthorized {
		t.Fatalf("admin handle accepted on different route: %d", status)
	}
	if status := useAdminHandle(handle, "/admin/admins"); status != http.StatusOK {
		t.Fatalf("admin handle target returned %d", status)
	}
	if status := useAdminHandle(handle, "/admin/admins"); status != http.StatusUnauthorized {
		t.Fatalf("replayed admin handle returned %d", status)
	}
	for _, log := range []*bytes.Buffer{input.textLog, input.jsonLog} {
		if bytes.Contains(log.Bytes(), []byte(handle)) {
			t.Fatal("ordinary CA access log exposed an Admin handle")
		}
	}
	revokedRoleHandle := issueAdminHandle()
	if err := a.RemoveAdmin(context.Background(), registeredAdmin.GetId()); err != nil {
		t.Fatalf("remove admin before handle use: %v", err)
	}
	if status := useAdminHandle(revokedRoleHandle, "/admin/admins"); status != http.StatusUnauthorized {
		t.Fatalf("removed admin used outstanding handle: %d", status)
	}
	return adminProvisioner.GetID()
}

// Exercise each scoped endpoint through the same proof transport used by the CLI.
func testSLHScopedPolicy(t *testing.T, scope string,
	read func() (*linkedca.Policy, error),
	create, update func(*linkedca.Policy) (*linkedca.Policy, error),
	remove func() error,
) {
	t.Helper()
	apply := func(method string, write func(*linkedca.Policy) (*linkedca.Policy, error), name string) {
		t.Helper()
		policy := &linkedca.Policy{
			X509: &linkedca.X509Policy{
				Deny: &linkedca.X509Names{Dns: []string{name}},
			},
		}
		written, err := write(policy)
		if err != nil {
			failSLHPolicy(t, scope+" "+method, err)
		}
		if !proto.Equal(written, policy) {
			t.Fatalf("SLH %s policy %s returned different content", scope, method)
		}
		got, err := read()
		if err != nil {
			failSLHPolicy(t, scope+" GET after "+method, err)
		}
		// The EAB store materializes an absent allow list as an empty
		// X509Names message. No additional name or rule is acceptable.
		if scope == "ACME by reference" || scope == "ACME by key ID" {
			policy.X509.Allow = &linkedca.X509Names{}
		}
		if !proto.Equal(got, policy) {
			t.Fatalf("SLH %s policy GET after %s returned different content (denied DNS count %d)",
				scope, method, len(got.GetX509().GetDeny().GetDns()))
		}
	}
	apply("POST", create, "first.invalid")
	apply("PUT", update, "second.invalid")
	if err := remove(); err != nil {
		failSLHPolicy(t, scope+" DELETE", err)
	}
	_, err := read()
	if problem, ok := errors.AsType[*clientca.AdminClientError](err); !ok || problem.Type != "notFound" {
		failSLHPolicy(t, scope+" GET after DELETE (expected notFound)", err)
	}
}

// Avoid printing wrapped URLs, proof headers or remote error messages.
// The loopback server separately records the route template and HTTP status.
func failSLHPolicy(t *testing.T, operation string, err error) {
	t.Helper()
	switch {
	case err == nil:
		t.Fatalf("SLH %s unexpectedly succeeded", operation)
	case errors.Is(err, context.DeadlineExceeded):
		t.Fatalf("SLH %s exceeded its deadline", operation)
	case errors.Is(err, context.Canceled):
		t.Fatalf("SLH %s canceled", operation)
	}
	if _, ok := errors.AsType[*clientca.AdminClientError](err); ok {
		t.Fatalf("SLH %s rejected by the administrative API", operation)
	}
	if transport, ok := errors.AsType[net.Error](err); ok {
		t.Fatalf("SLH %s transport error (%T, timeout=%t)", operation, transport, transport.Timeout())
	}
	for errors.Unwrap(err) != nil {
		err = errors.Unwrap(err)
	}
	t.Fatalf("SLH %s failed locally or while decoding the response (%T)", operation, err)
}
